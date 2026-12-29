///|
test "parse_dlr and extract_dlr_from_deliver_sm handle standard and 12-digit timestamps" {
  let raw = "id:smsc-9001 sub:001 dlvrd:001 submit date:261229140500 done date:261229140503 stat:DELIVRD err:000 text:Your OTP code is 1234"
  let dlr = @moonsmpp.parse_dlr(raw)
  assert_eq(dlr.id, "smsc-9001")
  assert_eq(dlr.sub, "001")
  assert_eq(dlr.dlvrd, "001")
  assert_eq(dlr.submit_date, "261229140500")
  assert_eq(dlr.done_date, "261229140503")
  assert_eq(dlr.stat, @moonsmpp.Delivered)
  assert_eq(dlr.err, "000")
  assert_eq(dlr.text, "Your OTP code is 1234")
  assert_eq(@moonsmpp.parse_dlr(dlr.format()), dlr)

  let deliver = @moonsmpp.Pdu::new(
    @moonsmpp.DeliverSm,
    55U,
    @moonsmpp.DeliverSm(
      @moonsmpp.ShortMessagePdu::new(
        @moonsmpp.Address::international("8613800138000"),
        @moonsmpp.Address::alphanumeric("AuthSvc"),
        @moonsmpp.encode_gsm7_unpacked(raw),
        esm_class=@moonsmpp.ESM_TYPE_SMSC_DLR,
      ),
    ),
    tlvs=[
      @moonsmpp.Tlv::receipted_message_id("smsc-9001"),
      @moonsmpp.Tlv::message_state(b'\x02'),
    ],
  )
  match @moonsmpp.extract_dlr_from_deliver_sm(deliver) {
    Some(extracted) => {
      assert_eq(extracted.id, "smsc-9001")
      assert_eq(extracted.tlv_message_id, Some("smsc-9001"))
      assert_eq(extracted.tlv_message_state, Some(@moonsmpp.Delivered))
    }
    None => fail("expected extracted DLR")
  }
}

///|
test "Sans-I/O Session end-to-end ESME <-> SMSC handshake, submit, DLR, keepalive, unbind" {
  let esme = @moonsmpp.Session::new(
    @moonsmpp.Esme,
    config={
      max_window: 2,
      enquire_link_interval_ms: 30000L,
      request_timeout_ms: 10000L,
      system_id: "client_esme",
    },
    now_ms=0L,
  )
  let smsc = @moonsmpp.Session::new(
    @moonsmpp.Smsc,
    config={
      max_window: 4,
      enquire_link_interval_ms: 30000L,
      request_timeout_ms: 10000L,
      system_id: "carrier_smsc",
    },
    now_ms=0L,
  )

  // 1. Bind transceiver handshake
  let bind_req = esme.send_bind(
    @moonsmpp.BindTransceiver,
    @moonsmpp.BindRequest::new("client_esme", "pw123"),
    100L,
  )
  let smsc_bind_step = smsc.receive_pdu(bind_req, 110L)
  assert_eq(smsc.state(), @moonsmpp.BoundTrx)
  assert_eq(smsc_bind_step.outgoing.length(), 1)
  let esme_bind_step = esme.receive_pdu(smsc_bind_step.outgoing[0], 120L)
  assert_eq(esme.state(), @moonsmpp.BoundTrx)
  assert_eq(esme.in_flight_count(), 0)
  assert_true(
    esme_bind_step.events.contains(
      @moonsmpp.Bound(system_id="carrier_smsc", state=@moonsmpp.BoundTrx),
    ),
  )

  // 2. Submit SM + window enforcement (max_window = 2)
  let sm = @moonsmpp.ShortMessagePdu::new(
    @moonsmpp.Address::alphanumeric("Demo"),
    @moonsmpp.Address::international("8613800138000"),
    b"Hello SMPP",
    registered_delivery=b'\x01',
  )
  let sub1 = esme.send_request(
    @moonsmpp.Pdu::new(@moonsmpp.SubmitSm, 0U, @moonsmpp.SubmitSm(sm)),
    200L,
  )
  let sub2 = esme.send_request(
    @moonsmpp.Pdu::new(@moonsmpp.SubmitSm, 0U, @moonsmpp.SubmitSm(sm)),
    205L,
  )
  assert_eq(esme.in_flight_count(), 2)
  // Third concurrent submit must fail with WindowFull
  try
    ignore(
      esme.send_request(
        @moonsmpp.Pdu::new(@moonsmpp.SubmitSm, 0U, @moonsmpp.SubmitSm(sm)),
        210L,
      ),
    )
  catch {
    @moonsmpp.WindowFull(in_flight~, max_window~) => {
      assert_eq(in_flight, 2)
      assert_eq(max_window, 2)
    }
    _ => fail("expected WindowFull")
  } noraise {
    _ => fail("expected WindowFull when window saturated")
  }

  // SMSC acknowledges both
  let s1 = smsc.receive_pdu(sub1, 220L)
  let s2 = smsc.receive_pdu(sub2, 225L)
  ignore(esme.receive_pdu(s1.outgoing[0], 230L))
  ignore(esme.receive_pdu(s2.outgoing[0], 235L))
  assert_eq(esme.in_flight_count(), 0)

  // 3. Idle timer schedules enquire_link keepalive
  let tick_step = esme.tick(31000L)
  assert_eq(tick_step.outgoing.length(), 1)
  assert_eq(tick_step.outgoing[0].command_id, @moonsmpp.EnquireLink)
  let smsc_enq = smsc.receive_pdu(tick_step.outgoing[0], 31010L)
  let esme_enq = esme.receive_pdu(smsc_enq.outgoing[0], 31020L)
  assert_true(
    esme_enq.events.contains(
      @moonsmpp.EnquireLinkAck(sequence=tick_step.outgoing[0].sequence_number),
    ),
  )

  // 4. Clean unbind
  let unbind = esme.send_request(@moonsmpp.Pdu::unbind(0U), 32000L)
  let smsc_unb = smsc.receive_pdu(unbind, 32010L)
  ignore(esme.receive_pdu(smsc_unb.outgoing[0], 32020L))
  assert_eq(esme.state(), @moonsmpp.Unbound)
  assert_eq(smsc.state(), @moonsmpp.Unbound)
}

///|
test "audit_pdus detects protocol state violations, payload conflict, and malformed UDH" {
  // submit_sm before bind + both short_message & message_payload + malformed UDH
  let bad_submit = @moonsmpp.Pdu::new(
    @moonsmpp.SubmitSm,
    1U,
    @moonsmpp.SubmitSm(
      @moonsmpp.ShortMessagePdu::new(
        @moonsmpp.Address::alphanumeric("Bad"),
        @moonsmpp.Address::international("8613800138000"),
        b"\x20abc", // udhl=32 > available bytes!
        esm_class=@moonsmpp.ESM_FEATURE_UDHI,
      ),
    ),
    tlvs=[@moonsmpp.Tlv::message_payload(b"conflict")],
  )
  let report = @moonsmpp.audit_pdus([bad_submit])
  assert_eq(report.error_count, 3)
  let codes = report.findings.map(f => f.code)
  assert_true(codes.contains("SMPP-PAYLOAD-BOTH"))
  assert_true(codes.contains("SMPP-UDH-MALFORMED"))
  assert_true(codes.contains("SMPP-STATE-SUBMIT"))
}
