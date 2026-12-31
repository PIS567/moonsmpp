///|
/// Peer role in a Sans-I/O SMPP session.
#derive(Eq, Debug)
pub(all) enum SessionRole {
  Esme
  Smsc
}

///|
/// SMPP v3.4 Section 2.2 session lifecycle states.
#derive(Eq, Debug)
pub(all) enum SessionState {
  Closed
  Open
  BoundTx
  BoundRx
  BoundTrx
  Unbound
}

///|
pub fn SessionState::name(self : SessionState) -> String {
  match self {
    Closed => "CLOSED"
    Open => "OPEN"
    BoundTx => "BOUND_TX"
    BoundRx => "BOUND_RX"
    BoundTrx => "BOUND_TRX"
    Unbound => "UNBOUND"
  }
}

///|
pub fn SessionState::is_bound(self : SessionState) -> Bool {
  match self {
    BoundTx | BoundRx | BoundTrx => true
    _ => false
  }
}

///|
/// Configuration for a Sans-I/O SMPP `Session`.
#derive(Eq, Debug)
pub(all) struct SessionConfig {
  max_window : Int32
  enquire_link_interval_ms : Int64
  request_timeout_ms : Int64
  system_id : String
}

///|
pub fn SessionConfig::default() -> SessionConfig {
  {
    max_window: 32,
    enquire_link_interval_ms: 30000L,
    request_timeout_ms: 10000L,
    system_id: "moonsmpp",
  }
}

///|
/// Metadata tracked for each in-flight outgoing request PDU.
#derive(Eq, Debug)
pub struct InFlightRequest {
  sequence_number : UInt32
  command_id : CommandId
  sent_at_ms : Int64
}

///|
/// Structured event emitted by `Session` after processing incoming traffic or timers.
#derive(Eq, Debug)
pub(all) enum SessionEvent {
  StateChanged(from~ : SessionState, to~ : SessionState)
  Bound(system_id~ : String, state~ : SessionState)
  BindRejected(status~ : CommandStatus)
  SubmitReceived(sequence~ : UInt32, pdu~ : Pdu)
  SubmitAck(sequence~ : UInt32, status~ : CommandStatus, message_id~ : String)
  DeliverReceived(sequence~ : UInt32, pdu~ : Pdu)
  DlrReceived(sequence~ : UInt32, dlr~ : DeliveryReceipt)
  DeliverAck(sequence~ : UInt32, status~ : CommandStatus)
  EnquireLinkAck(sequence~ : UInt32)
  Unbound
  RequestTimedOut(sequence~ : UInt32, command_id~ : CommandId)
  ProtocolViolation(
    sequence~ : UInt32,
    status~ : CommandStatus,
    reason~ : String,
  )
}

///|
/// Deterministic output of a single `Session` step: outgoing PDUs to transmit + events.
#derive(Eq, Debug)
pub(all) struct SessionStep {
  outgoing : Array[Pdu]
  events : Array[SessionEvent]
}

///|
/// Pure, deterministic Sans-I/O SMPP v3.4/v5.0 Session State Machine.
///
/// Manages connection state transitions, monotonic sequence allocation,
/// sliding-window flow control, keepalive scheduling, and request timeouts
/// without performing any OS socket I/O.
pub struct Session {
  role : SessionRole
  config : SessionConfig
  mut state : SessionState
  mut next_seq : UInt32
  mut last_activity_ms : Int64
  in_flight : Map[UInt32, InFlightRequest]
}

///|
pub fn Session::new(
  role : SessionRole,
  config~ : SessionConfig = SessionConfig::default(),
  now_ms~ : Int64 = 0L,
) -> Session {
  {
    role,
    config,
    state: Open,
    next_seq: 1U,
    last_activity_ms: now_ms,
    in_flight: {},
  }
}

///|
pub fn Session::state(self : Session) -> SessionState {
  self.state
}

///|
pub fn Session::in_flight_count(self : Session) -> Int32 {
  self.in_flight.length()
}

///|
/// Allocates the next valid SMPP sequence number (`1..=0x7FFFFFFF`, skipping `0`).
pub fn Session::alloc_sequence(self : Session) -> UInt32 {
  let seq = self.next_seq
  self.next_seq = if seq >= 0x7FFFFFFFU { 1U } else { seq + 1U }
  seq
}

///|
fn Session::transition(
  self : Session,
  next : SessionState,
  events : Array[SessionEvent],
) -> Unit {
  if self.state != next {
    let prev = self.state
    self.state = next
    events.push(StateChanged(from=prev, to=next))
  }
}

///|
fn Session::can_send_request(self : Session, cmd : CommandId) -> Bool {
  match (self.role, self.state, cmd) {
    (Esme, Open, BindTransmitter | BindReceiver | BindTransceiver) => true
    (
      Esme,
      BoundTx
      | BoundTrx,
      SubmitSm
      | SubmitMulti
      | QuerySm
      | CancelSm
      | ReplaceSm
      | DataSm
      | BroadcastSm
      | QueryBroadcastSm
      | CancelBroadcastSm,
    ) => true
    (Smsc, BoundRx | BoundTrx, DeliverSm | DataSm) => true
    (_, BoundTx | BoundRx | BoundTrx, EnquireLink | Unbind) => true
    _ => false
  }
}

///|
fn Session::can_receive_request(self : Session, cmd : CommandId) -> Bool {
  match (self.role, self.state, cmd) {
    (Smsc, Open, BindTransmitter | BindReceiver | BindTransceiver) => true
    (
      Smsc,
      BoundTx
      | BoundTrx,
      SubmitSm
      | SubmitMulti
      | QuerySm
      | CancelSm
      | ReplaceSm
      | DataSm
      | BroadcastSm
      | QueryBroadcastSm
      | CancelBroadcastSm,
    ) => true
    (Esme, BoundRx | BoundTrx, DeliverSm | DataSm) => true
    (_, BoundTx | BoundRx | BoundTrx, EnquireLink | Unbind) => true
    _ => false
  }
}

///|
/// Queues an outgoing request PDU on the session, validating state and sliding window,
/// assigning a fresh sequence number if `pdu.sequence_number == 0`, and recording it in-flight.
pub fn Session::send_request(
  self : Session,
  pdu : Pdu,
  now_ms : Int64,
) -> Pdu raise SmppError {
  if pdu.command_id.is_response() {
    raise InvalidFieldValue(
      field="command_id",
      reason="send_request expects a request PDU, not a response",
    )
  }
  if !self.can_send_request(pdu.command_id) {
    raise InvalidSessionState(
      state=self.state.name(),
      command=pdu.command_id.name(),
    )
  }
  if self.in_flight.length() >= self.config.max_window {
    raise WindowFull(
      in_flight=self.in_flight.length(),
      max_window=self.config.max_window,
    )
  }
  let seq = if pdu.sequence_number == 0U {
    self.alloc_sequence()
  } else {
    pdu.sequence_number
  }
  let out = { ..pdu, sequence_number: seq, }
  self.in_flight[seq] = {
    sequence_number: seq,
    command_id: out.command_id,
    sent_at_ms: now_ms,
  }
  self.last_activity_ms = now_ms
  out
}

///|
/// Convenience helper for an ESME to initiate a bind request.
pub fn Session::send_bind(
  self : Session,
  mode : CommandId,
  req : BindRequest,
  now_ms : Int64,
) -> Pdu raise SmppError {
  let body : PduBody = match mode {
    BindTransmitter => PduBody::BindTransmitter(req)
    BindReceiver => PduBody::BindReceiver(req)
    BindTransceiver => PduBody::BindTransceiver(req)
    _ =>
      raise InvalidFieldValue(
        field="mode",
        reason="expected BindTransmitter, BindReceiver, or BindTransceiver",
      )
  }
  self.send_request(Pdu::new(mode, 0U, body), now_ms)
}

///|
/// Processes an incoming decoded PDU against the session state machine and returns
/// any auto-generated responses (`outgoing`) plus structured `events`.
pub fn Session::receive_pdu(
  self : Session,
  pdu : Pdu,
  now_ms : Int64,
) -> SessionStep {
  self.last_activity_ms = now_ms
  let outgoing : Array[Pdu] = []
  let events : Array[SessionEvent] = []
  if pdu.command_id == GenericNack {
    self.in_flight.remove(pdu.sequence_number)
    events.push(
      ProtocolViolation(
        sequence=pdu.sequence_number,
        status=pdu.command_status,
        reason="peer sent generic_nack",
      ),
    )
    return { outgoing, events, }
  }
  if pdu.command_id.is_response() {
    match self.in_flight.get(pdu.sequence_number) {
      None => {
        events.push(
          ProtocolViolation(
            sequence=pdu.sequence_number,
            status=EsmeRinvcmdid,
            reason="response sequence not found in in-flight window",
          ),
        )
        return { outgoing, events, }
      }
      Some(req) => {
        self.in_flight.remove(pdu.sequence_number)
        if req.command_id.response_id() != Some(pdu.command_id) {
          events.push(
            ProtocolViolation(
              sequence=pdu.sequence_number,
              status=EsmeRinvcmdid,
              reason="response command_id does not match in-flight request",
            ),
          )
          return { outgoing, events, }
        }
        match pdu.command_id {
          BindTransmitterResp | BindReceiverResp | BindTransceiverResp =>
            if pdu.command_status.is_ok() {
              let target_state = match pdu.command_id {
                BindTransmitterResp => BoundTx
                BindReceiverResp => BoundRx
                _ => BoundTrx
              }
              self.transition(target_state, events)
              let sys_id = match pdu.body {
                BindTransmitterResp(b)
                | BindReceiverResp(b)
                | BindTransceiverResp(b) => b.system_id
                _ => ""
              }
              events.push(Bound(system_id=sys_id, state=target_state))
            } else {
              events.push(BindRejected(status=pdu.command_status))
            }
          SubmitSmResp => {
            let msg_id = match pdu.body {
              SubmitSmResp(m) => m.message_id
              _ => ""
            }
            events.push(
              SubmitAck(
                sequence=pdu.sequence_number,
                status=pdu.command_status,
                message_id=msg_id,
              ),
            )
          }
          DeliverSmResp =>
            events.push(
              DeliverAck(
                sequence=pdu.sequence_number,
                status=pdu.command_status,
              ),
            )
          EnquireLinkResp =>
            events.push(EnquireLinkAck(sequence=pdu.sequence_number))
          UnbindResp => {
            self.transition(Unbound, events)
            events.push(Unbound)
          }
          _ => ()
        }
        return { outgoing, events, }
      }
    }
  }
  // Incoming request PDU
  if !self.can_receive_request(pdu.command_id) {
    let status = if self.state.is_bound() &&
      (
        pdu.command_id == BindTransmitter ||
        pdu.command_id == BindReceiver ||
        pdu.command_id == BindTransceiver
      ) {
      EsmeRalybnd
    } else {
      EsmeRinvbndsts
    }
    match pdu.command_id.response_id() {
      Some(resp_id) =>
        outgoing.push(
          Pdu::new(resp_id, pdu.sequence_number, Empty, command_status=status),
        )
      None => outgoing.push(Pdu::generic_nack(pdu.sequence_number, status))
    }
    events.push(
      ProtocolViolation(
        sequence=pdu.sequence_number,
        status~,
        reason="command \{pdu.command_id.name()} not allowed in state \{self.state.name()}",
      ),
    )
    return { outgoing, events, }
  }
  match pdu.command_id {
    BindTransmitter | BindReceiver | BindTransceiver => {
      let (next_state, resp_id, resp_body) : (SessionState, CommandId, PduBody) = match
        pdu.command_id {
        BindTransmitter =>
          (
            BoundTx,
            CommandId::BindTransmitterResp,
            PduBody::BindTransmitterResp({ system_id: self.config.system_id, }),
          )
        BindReceiver =>
          (
            BoundRx,
            CommandId::BindReceiverResp,
            PduBody::BindReceiverResp({ system_id: self.config.system_id, }),
          )
        _ =>
          (
            BoundTrx,
            CommandId::BindTransceiverResp,
            PduBody::BindTransceiverResp({ system_id: self.config.system_id, }),
          )
      }
      self.transition(next_state, events)
      let peer_sys_id = match pdu.body {
        BindTransmitter(b) | BindReceiver(b) | BindTransceiver(b) => b.system_id
        _ => ""
      }
      events.push(Bound(system_id=peer_sys_id, state=next_state))
      outgoing.push(
        Pdu::new(resp_id, pdu.sequence_number, resp_body, tlvs=[
          Tlv::sc_interface_version(INTERFACE_VERSION_34),
        ]),
      )
    }
    EnquireLink => outgoing.push(Pdu::enquire_link_resp(pdu.sequence_number))
    Unbind => {
      self.transition(Unbound, events)
      events.push(Unbound)
      outgoing.push(Pdu::unbind_resp(pdu.sequence_number))
    }
    SubmitSm => {
      events.push(SubmitReceived(sequence=pdu.sequence_number, pdu~))
      let msg_id = "smsc-\{pdu.sequence_number}"
      outgoing.push(
        Pdu::new(
          SubmitSmResp,
          pdu.sequence_number,
          SubmitSmResp({ message_id: msg_id, }),
        ),
      )
    }
    DeliverSm => {
      events.push(DeliverReceived(sequence=pdu.sequence_number, pdu~))
      let dlr_opt = try extract_dlr_from_deliver_sm(pdu) catch {
        _ => None
      } noraise {
        v => v
      }
      if dlr_opt is Some(dlr) {
        events.push(DlrReceived(sequence=pdu.sequence_number, dlr~))
      }
      outgoing.push(
        Pdu::new(
          DeliverSmResp,
          pdu.sequence_number,
          DeliverSmResp({ message_id: "", }),
        ),
      )
    }
    _ => ()
  }
  { outgoing, events, }
}

///|
/// Advances deterministic session timers: expires timed-out in-flight requests
/// and schedules an `enquire_link` keepalive if the link has been idle while bound.
pub fn Session::tick(self : Session, now_ms : Int64) -> SessionStep {
  let outgoing : Array[Pdu] = []
  let events : Array[SessionEvent] = []
  let expired : Array[(UInt32, CommandId)] = []
  for seq, req in self.in_flight {
    if now_ms - req.sent_at_ms >= self.config.request_timeout_ms {
      expired.push((seq, req.command_id))
    }
  }
  for item in expired {
    self.in_flight.remove(item.0)
    events.push(RequestTimedOut(sequence=item.0, command_id=item.1))
  }
  if self.state.is_bound() &&
    now_ms - self.last_activity_ms >= self.config.enquire_link_interval_ms &&
    self.in_flight.length() < self.config.max_window {
    let seq = self.alloc_sequence()
    let enq = Pdu::enquire_link(seq)
    self.in_flight[seq] = {
      sequence_number: seq,
      command_id: EnquireLink,
      sent_at_ms: now_ms,
    }
    self.last_activity_ms = now_ms
    outgoing.push(enq)
  }
  { outgoing, events, }
}
