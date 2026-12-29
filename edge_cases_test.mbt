///|
test "round-trip cancel_sm, replace_sm, outbind, alert_notification, and unknown command" {
  let cancel = @moonsmpp.Pdu::new(
    @moonsmpp.CancelSm,
    11U,
    @moonsmpp.CancelSm({
      service_type: "OTP",
      message_id: "msg-404",
      source_addr: @moonsmpp.Address::alphanumeric("Auth"),
      dest_addr: @moonsmpp.Address::international("8613800138000"),
    }),
  )
  assert_eq(@moonsmpp.decode_pdu(@moonsmpp.encode_pdu(cancel)), cancel)

  let replace = @moonsmpp.Pdu::new(
    @moonsmpp.ReplaceSm,
    12U,
    @moonsmpp.ReplaceSm({
      message_id: "msg-405",
      source_addr: @moonsmpp.Address::alphanumeric("Auth"),
      schedule_delivery_time: "",
      validity_period: "",
      registered_delivery: b'\x01',
      sm_default_msg_id: b'\x00',
      short_message: b"Updated alert text",
    }),
  )
  assert_eq(@moonsmpp.decode_pdu(@moonsmpp.encode_pdu(replace)), replace)

  let outbind = @moonsmpp.Pdu::new(
    @moonsmpp.Outbind,
    13U,
    @moonsmpp.Outbind({ system_id: "smsc01", password: "secret", }),
  )
  assert_eq(@moonsmpp.decode_pdu(@moonsmpp.encode_pdu(outbind)), outbind)

  let alert = @moonsmpp.Pdu::new(
    @moonsmpp.AlertNotification,
    14U,
    @moonsmpp.AlertNotification({
      source_addr: @moonsmpp.Address::international("8613800138000"),
      esme_addr: @moonsmpp.Address::alphanumeric("Gateway"),
    }),
    tlvs=[@moonsmpp.Tlv::uint8(@moonsmpp.TAG_MS_AVAILABILITY_STATUS, b'\x00')],
  )
  assert_eq(@moonsmpp.decode_pdu(@moonsmpp.encode_pdu(alert)), alert)

  let custom = @moonsmpp.Pdu::new(
    @moonsmpp.CommandId::Unknown(0x00010203U),
    15U,
    @moonsmpp.Raw(b"\xde\xad\xbe\xef"),
  )
  assert_eq(@moonsmpp.decode_pdu(@moonsmpp.encode_pdu(custom)), custom)
}

///|
test "bounded decoding rejects missing NUL, field overflow, TLV overflow, and bad encodings" {
  // Missing NUL terminator in bind_transceiver_resp
  let bad_bind_resp = @moonsmpp.hex_to_bytes(
    "00000014 80000009 00000000 00000001 41424344",
  )
  try ignore(@moonsmpp.decode_pdu(bad_bind_resp)) catch {
    @moonsmpp.MissingNullTerminator(field~, ..) => assert_eq(field, "system_id")
    _ => fail("expected MissingNullTerminator")
  } noraise {
    _ => fail("expected MissingNullTerminator")
  }

  // system_id > 15 chars (16 including NUL) fails on encode
  let too_long_bind = @moonsmpp.Pdu::new(
    @moonsmpp.BindTransceiver,
    1U,
    @moonsmpp.BindTransceiver(
      @moonsmpp.BindRequest::new("system_id_way_too_long", "pw"),
    ),
  )
  try ignore(@moonsmpp.encode_pdu(too_long_bind)) catch {
    @moonsmpp.FieldTooLong(field~, ..) => assert_eq(field, "system_id")
    _ => fail("expected FieldTooLong")
  } noraise {
    _ => fail("expected FieldTooLong")
  }

  // TooManyTlvs limit enforcement
  let many_tlv_pdu = @moonsmpp.Pdu::new(
    @moonsmpp.SubmitSmResp,
    2U,
    @moonsmpp.SubmitSmResp({ message_id: "m1", }),
    tlvs=[
      @moonsmpp.Tlv::uint8(0x1400, b'\x01'),
      @moonsmpp.Tlv::uint8(0x1401, b'\x02'),
      @moonsmpp.Tlv::uint8(0x1402, b'\x03'),
    ],
  )
  let wire = @moonsmpp.encode_pdu(many_tlv_pdu)
  let tight : @moonsmpp.DecodeLimits = {
    max_pdu_length: 65536,
    max_tlv_count: 2,
    max_dest_addresses: 255,
  }
  try ignore(@moonsmpp.decode_pdu_with_limits(wire, tight)) catch {
    @moonsmpp.TooManyTlvs(max~, ..) => assert_eq(max, 2)
    _ => fail("expected TooManyTlvs")
  } noraise {
    _ => fail("expected TooManyTlvs")
  }

  // Bad GSM-7 dangling escape and odd-length UCS-2
  try ignore(@moonsmpp.decode_gsm7_unpacked(b"\x41\x1B")) catch {
    @moonsmpp.InvalidEncoding(encoding~, ..) => assert_eq(encoding, "GSM-7")
    _ => fail("expected InvalidEncoding for GSM-7")
  } noraise {
    _ => fail("expected InvalidEncoding")
  }
  try ignore(@moonsmpp.decode_ucs2(b"\x00\x41\x00")) catch {
    @moonsmpp.InvalidEncoding(encoding~, ..) => assert_eq(encoding, "UCS-2")
    _ => fail("expected InvalidEncoding for UCS-2")
  } noraise {
    _ => fail("expected InvalidEncoding")
  }

  // Invalid hex
  try ignore(@moonsmpp.hex_to_bytes("00zz")) catch {
    @moonsmpp.InvalidHex(..) => ()
    _ => fail("expected InvalidHex")
  } noraise {
    _ => fail("expected InvalidHex")
  }
}

///|
test "Session enforces role/state matrix, timeouts, and automatic DLR event extraction" {
  let esme = @moonsmpp.Session::new(
    @moonsmpp.Esme,
    config={
      max_window: 4,
      enquire_link_interval_ms: 30000L,
      request_timeout_ms: 5000L,
      system_id: "rx_only",
    },
    now_ms=0L,
  )
  let smsc = @moonsmpp.Session::new(@moonsmpp.Smsc, now_ms=0L)

  // Bind receiver only
  let bind_rx = esme.send_bind(
    @moonsmpp.BindReceiver,
    @moonsmpp.BindRequest::new("rx_only", "pw"),
    10L,
  )
  let s_step = smsc.receive_pdu(bind_rx, 20L)
  ignore(esme.receive_pdu(s_step.outgoing[0], 30L))
  assert_eq(esme.state(), @moonsmpp.BoundRx)

  // Attempting submit_sm while BoundRx must raise InvalidSessionState
  let sm = @moonsmpp.ShortMessagePdu::new(
    @moonsmpp.Address::alphanumeric("A"),
    @moonsmpp.Address::international("8613800138000"),
    b"hi",
  )
  try
    ignore(
      esme.send_request(
        @moonsmpp.Pdu::new(@moonsmpp.SubmitSm, 0U, @moonsmpp.SubmitSm(sm)),
        40L,
      ),
    )
  catch {
    @moonsmpp.InvalidSessionState(state~, command~) => {
      assert_eq(state, "BOUND_RX")
      assert_eq(command, "submit_sm")
    }
    _ => fail("expected InvalidSessionState")
  } noraise {
    _ => fail("expected InvalidSessionState on BoundRx submit_sm")
  }

  // Incoming deliver_sm DLR automatically emits DlrReceived and DeliverSmResp
  let dlr_text = "id:msg-77 sub:001 dlvrd:001 submit date:2612291400 done date:2612291401 stat:DELIVRD err:000 text:OTP"
  let deliver = smsc.send_request(
    @moonsmpp.Pdu::new(
      @moonsmpp.DeliverSm,
      0U,
      @moonsmpp.DeliverSm(
        @moonsmpp.ShortMessagePdu::new(
          @moonsmpp.Address::international("8613800138000"),
          @moonsmpp.Address::alphanumeric("A"),
          @moonsmpp.encode_gsm7_unpacked(dlr_text),
          esm_class=@moonsmpp.ESM_TYPE_SMSC_DLR,
        ),
      ),
    ),
    100L,
  )
  let recv = esme.receive_pdu(deliver, 110L)
  assert_eq(recv.outgoing.length(), 1)
  assert_eq(recv.outgoing[0].command_id, @moonsmpp.DeliverSmResp)
  let mut got_dlr = false
  for ev in recv.events {
    if ev is @moonsmpp.DlrReceived(dlr~, ..) {
      assert_eq(dlr.id, "msg-77")
      assert_eq(dlr.stat, @moonsmpp.Delivered)
      got_dlr = true
    }
  }
  assert_true(got_dlr)

  // Request timeout on SMSC if ESME never responds to a second deliver_sm
  let deliver2 = smsc.send_request(
    @moonsmpp.Pdu::new(@moonsmpp.DeliverSm, 0U, @moonsmpp.DeliverSm(sm)),
    200L,
  )
  let timeout_step = smsc.tick(20000L)
  assert_true(
    timeout_step.events.contains(
      @moonsmpp.RequestTimedOut(
        sequence=deliver2.sequence_number,
        command_id=@moonsmpp.DeliverSm,
      ),
    ),
  )
}

///|
test "audit_pdus reports duplicate TLVs, mismatched commands, orphan requests, and clean traces" {
  let req = @moonsmpp.Pdu::new(
    @moonsmpp.BindTransceiver,
    1U,
    @moonsmpp.BindTransceiver(@moonsmpp.BindRequest::new("esme", "pw")),
    tlvs=[
      @moonsmpp.Tlv::uint8(0x1400, b'\x01'),
      @moonsmpp.Tlv::uint8(0x1400, b'\x02'),
    ],
  )
  let bad_resp = @moonsmpp.Pdu::new(
    @moonsmpp.SubmitSmResp,
    1U,
    @moonsmpp.SubmitSmResp({ message_id: "x", }),
  )
  let orphan = @moonsmpp.Pdu::enquire_link(2U)
  let report = @moonsmpp.audit_pdus([req, bad_resp, orphan])
  let codes = report.findings.map(f => f.code)
  assert_true(codes.contains("SMPP-TLV-DUP"))
  assert_true(codes.contains("SMPP-CMD-MISMATCH"))
  assert_true(codes.contains("SMPP-SEQ-ORPHAN"))
  assert_true(report.format_text().contains("SMPP-CMD-MISMATCH"))

  // Clean trace passes with 0 findings
  let clean = @moonsmpp.audit_pdus([
    @moonsmpp.Pdu::new(
      @moonsmpp.BindTransceiver,
      1U,
      @moonsmpp.BindTransceiver(@moonsmpp.BindRequest::new("esme", "pw")),
    ),
    @moonsmpp.Pdu::new(
      @moonsmpp.BindTransceiverResp,
      1U,
      @moonsmpp.BindTransceiverResp({ system_id: "smsc", }),
    ),
    @moonsmpp.Pdu::enquire_link(2U),
    @moonsmpp.Pdu::enquire_link_resp(2U),
    @moonsmpp.Pdu::unbind(3U),
    @moonsmpp.Pdu::unbind_resp(3U),
  ])
  assert_eq(clean.error_count, 0)
  assert_eq(clean.warning_count, 0)
  assert_true(clean.format_text().contains("Status: PASS"))
}
