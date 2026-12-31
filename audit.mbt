///|
/// Severity classification for SMPP compliance audit diagnostics.
#derive(Eq, Debug)
pub(all) enum AuditSeverity {
  Info
  Warning
  Error
}

///|
pub fn AuditSeverity::label(self : AuditSeverity) -> String {
  match self {
    Info => "INFO"
    Warning => "WARN"
    Error => "ERROR"
  }
}

///|
/// Single protocol compliance finding associated with a PDU index in a trace.
#derive(Eq, Debug)
pub(all) struct AuditFinding {
  pdu_index : Int32
  sequence_number : UInt32
  severity : AuditSeverity
  code : String
  message : String
}

///|
/// Summary report produced by `audit_pdus`.
#derive(Eq, Debug)
pub(all) struct AuditReport {
  total_pdus : Int32
  request_count : Int32
  response_count : Int32
  error_count : Int32
  warning_count : Int32
  findings : Array[AuditFinding]
}

///|
/// Audits a sequence of decoded SMPP PDUs for common wire, TLV, UDH, sequence-pairing,
/// and bind-lifecycle compliance issues per SMPP v3.4/v5.0.
pub fn audit_pdus(pdus : Array[Pdu]) -> AuditReport {
  let findings : Array[AuditFinding] = []
  let pending_reqs : Map[UInt32, (Int32, CommandId)] = Map([])
  let mut req_count = 0
  let mut resp_count = 0
  let mut bound_state : SessionState = Open
  for idx in 0..<pdus.length() {
    let pdu = pdus[idx]
    let seq = pdu.sequence_number
    if seq == 0U {
      findings.push({
        pdu_index: idx,
        sequence_number: seq,
        severity: Warning,
        code: "SMPP-SEQ-001",
        message: "sequence_number is 0 (spec reserves 0x00000001..0x7FFFFFFF)",
      })
    }
    // Check duplicate TLV tags and validate each TLV against SMPP v3.4/v5.0 schema.
    let seen_tags : Map[UInt16, Bool] = Map([])
    for t in pdu.tlvs {
      if seen_tags.contains(t.tag) {
        findings.push({
          pdu_index: idx,
          sequence_number: seq,
          severity: Warning,
          code: "SMPP-TLV-DUP",
          message: "duplicate TLV tag 0x\{u16_to_hex(t.tag)} (\{tlv_tag_name(t.tag)})",
        })
      } else {
        seen_tags[t.tag] = true
      }
      if validate_tlv(t) is Some(issue) {
        findings.push({
          pdu_index: idx,
          sequence_number: seq,
          severity: Error,
          code: "SMPP-TLV-INVALID",
          message: "TLV 0x\{u16_to_hex(issue.tag)} (\{issue.tag_name}): \{issue.reason}",
        })
      }
    }
    // Check short_message + message_payload TLV mutual exclusion (SMPP v3.4 Sec 4.4.1),
    // UDHI bit consistency, and SMPP time format validity.
    match pdu.body {
      SubmitSm(sm) | DeliverSm(sm) => {
        if sm.schedule_delivery_time.length() > 0 {
          try ignore(parse_smpp_time(sm.schedule_delivery_time)) catch {
            _ =>
              findings.push({
                pdu_index: idx,
                sequence_number: seq,
                severity: Error,
                code: "SMPP-TIME-INVALID",
                message: "invalid schedule_delivery_time '\{sm.schedule_delivery_time}'",
              })
          } noraise {
            _ => ()
          }
        }
        if sm.validity_period.length() > 0 {
          try ignore(parse_smpp_time(sm.validity_period)) catch {
            _ =>
              findings.push({
                pdu_index: idx,
                sequence_number: seq,
                severity: Error,
                code: "SMPP-TIME-INVALID",
                message: "invalid validity_period '\{sm.validity_period}'",
              })
          } noraise {
            _ => ()
          }
        }
        let has_payload_tlv = find_tlv(pdu.tlvs, TAG_MESSAGE_PAYLOAD) is Some(_)
        if sm.short_message.length() > 0 && has_payload_tlv {
          findings.push({
            pdu_index: idx,
            sequence_number: seq,
            severity: Error,
            code: "SMPP-PAYLOAD-BOTH",
            message: "both short_message and message_payload TLV (0x0424) are populated; spec requires mutual exclusion",
          })
        }
        if esm_has_udhi(sm.esm_class) {
          let payload = pdu.effective_payload()
          try ignore(parse_udh(payload)) catch {
            _ =>
              findings.push({
                pdu_index: idx,
                sequence_number: seq,
                severity: Error,
                code: "SMPP-UDH-MALFORMED",
                message: "esm_class sets UDHI (0x40) but payload does not begin with a valid User Data Header",
              })
          } noraise {
            _ => ()
          }
        }
        if pdu.command_id == DeliverSm && esm_is_delivery_receipt(sm.esm_class) {
          try extract_dlr_from_deliver_sm(pdu) catch {
            _ =>
              findings.push({
                pdu_index: idx,
                sequence_number: seq,
                severity: Warning,
                code: "SMPP-DLR-MALFORMED",
                message: "deliver_sm sets SMSC DLR flag in esm_class but payload is not a valid Appendix B delivery receipt",
              })
          } noraise {
            Some(dlr) =>
              if dlr.tlv_message_id is Some(tlv_id) &&
                tlv_id.length() > 0 &&
                dlr.id.length() > 0 &&
                tlv_id != dlr.id {
                findings.push({
                  pdu_index: idx,
                  sequence_number: seq,
                  severity: Warning,
                  code: "SMPP-DLR-MISMATCH",
                  message: "receipted_message_id TLV ('\{tlv_id}') disagrees with DLR body id ('\{dlr.id}')",
                })
              }
            None => ()
          }
        }
      }
      BroadcastSm(b) => {
        if b.schedule_delivery_time.length() > 0 {
          try ignore(parse_smpp_time(b.schedule_delivery_time)) catch {
            _ =>
              findings.push({
                pdu_index: idx,
                sequence_number: seq,
                severity: Error,
                code: "SMPP-TIME-INVALID",
                message: "invalid broadcast schedule_delivery_time '\{b.schedule_delivery_time}'",
              })
          } noraise {
            _ => ()
          }
        }
        if b.validity_period.length() > 0 {
          try ignore(parse_smpp_time(b.validity_period)) catch {
            _ =>
              findings.push({
                pdu_index: idx,
                sequence_number: seq,
                severity: Error,
                code: "SMPP-TIME-INVALID",
                message: "invalid broadcast validity_period '\{b.validity_period}'",
              })
          } noraise {
            _ => ()
          }
        }
      }
      _ => ()
    }
    // Check request/response sequence pairing and session bind legality.
    if pdu.command_id.is_response() {
      resp_count += 1
      if pdu.command_id != GenericNack {
        match pending_reqs.get(seq) {
          None =>
            findings.push({
              pdu_index: idx,
              sequence_number: seq,
              severity: Warning,
              code: "SMPP-SEQ-UNMATCHED-RESP",
              message: "response \{pdu.command_id.name()} has no matching earlier request for sequence \{seq}",
            })
          Some((_, req_cmd)) => {
            pending_reqs.remove(seq)
            if req_cmd.response_id() != Some(pdu.command_id) {
              findings.push({
                pdu_index: idx,
                sequence_number: seq,
                severity: Error,
                code: "SMPP-CMD-MISMATCH",
                message: "response \{pdu.command_id.name()} does not match request \{req_cmd.name()} on sequence \{seq}",
              })
            }
          }
        }
      }
      if pdu.command_status.is_ok() {
        match pdu.command_id {
          BindTransmitterResp => bound_state = BoundTx
          BindReceiverResp => bound_state = BoundRx
          BindTransceiverResp => bound_state = BoundTrx
          UnbindResp => bound_state = Unbound
          _ => ()
        }
      }
    } else {
      req_count += 1
      if pdu.command_id == SubmitSm &&
        bound_state != BoundTx &&
        bound_state != BoundTrx {
        findings.push({
          pdu_index: idx,
          sequence_number: seq,
          severity: Error,
          code: "SMPP-STATE-SUBMIT",
          message: "submit_sm sent while session state is \{bound_state.name()} (requires BOUND_TX or BOUND_TRX)",
        })
      }
      if pdu.command_id == DeliverSm &&
        bound_state != BoundRx &&
        bound_state != BoundTrx {
        findings.push({
          pdu_index: idx,
          sequence_number: seq,
          severity: Error,
          code: "SMPP-STATE-DELIVER",
          message: "deliver_sm sent while session state is \{bound_state.name()} (requires BOUND_RX or BOUND_TRX)",
        })
      }
      if pdu.command_id == BroadcastSm &&
        bound_state != BoundTx &&
        bound_state != BoundTrx {
        findings.push({
          pdu_index: idx,
          sequence_number: seq,
          severity: Error,
          code: "SMPP-STATE-BROADCAST",
          message: "broadcast_sm sent while session state is \{bound_state.name()} (requires BOUND_TX or BOUND_TRX)",
        })
      }
      if pdu.command_id.response_id() is Some(_) {
        if pending_reqs.contains(seq) {
          findings.push({
            pdu_index: idx,
            sequence_number: seq,
            severity: Warning,
            code: "SMPP-SEQ-REUSED",
            message: "sequence \{seq} reused while an earlier request is still awaiting a response",
          })
        }
        pending_reqs[seq] = (idx, pdu.command_id)
      }
    }
  }
  // Report any requests that never received a response in the trace.
  for seq, entry in pending_reqs {
    findings.push({
      pdu_index: entry.0,
      sequence_number: seq,
      severity: Info,
      code: "SMPP-SEQ-ORPHAN",
      message: "request \{entry.1.name()} (seq=\{seq}) has no response in trace",
    })
  }
  let mut err_count = 0
  let mut warn_count = 0
  for f in findings {
    match f.severity {
      Error => err_count += 1
      Warning => warn_count += 1
      Info => ()
    }
  }
  {
    total_pdus: pdus.length(),
    request_count: req_count,
    response_count: resp_count,
    error_count: err_count,
    warning_count: warn_count,
    findings,
  }
}

///|
/// Formats an `AuditReport` as a deterministic, human-readable multi-line diagnostic report.
pub fn AuditReport::format_text(self : AuditReport) -> String {
  let sb = StringBuilder()
  sb.write_string(
    "SMPP Audit Summary: pdus=\{self.total_pdus} requests=\{self.request_count} responses=\{self.response_count} errors=\{self.error_count} warnings=\{self.warning_count}\n",
  )
  if self.findings.is_empty() {
    sb.write_string("Status: PASS (0 findings)\n")
  } else {
    for f in self.findings {
      sb.write_string(
        "[\{f.severity.label()}] #\{f.pdu_index} seq=\{f.sequence_number} \{f.code}: \{f.message}\n",
      )
    }
  }
  sb.to_string()
}
