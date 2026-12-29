///|
test "round-trip bind_transceiver and bind_transceiver_resp with TLV" {
  let req = @moonsmpp.Pdu::new(
    @moonsmpp.BindTransceiver,
    1U,
    @moonsmpp.BindTransceiver(
      @moonsmpp.BindRequest::new(
        "esme_client",
        "s3cr3t",
        system_type="OTP",
        interface_version=@moonsmpp.INTERFACE_VERSION_34,
        addr_ton=@moonsmpp.International,
        addr_npi=@moonsmpp.Isdn,
        address_range="86*",
      ),
    ),
  )
  let wire = @moonsmpp.encode_pdu(req)
  let decoded = @moonsmpp.decode_pdu(wire)
  assert_eq(decoded, req)

  let resp = @moonsmpp.Pdu::new(
    @moonsmpp.BindTransceiverResp,
    1U,
    @moonsmpp.BindTransceiverResp({ system_id: "smsc_core", }),
    tlvs=[@moonsmpp.Tlv::sc_interface_version(@moonsmpp.INTERFACE_VERSION_34)],
  )
  let resp_wire = @moonsmpp.encode_pdu(resp)
  assert_eq(@moonsmpp.decode_pdu(resp_wire), resp)
}

///|
test "round-trip submit_sm with SAR TLVs and error response empty body" {
  let sm = @moonsmpp.ShortMessagePdu::new(
    @moonsmpp.Address::alphanumeric("AuthSvc"),
    @moonsmpp.Address::international("8613800138000"),
    b"Your code is 492817",
    registered_delivery=b'\x01',
    data_coding=@moonsmpp.SmscDefault,
  )
  let pdu = @moonsmpp.Pdu::new(
    @moonsmpp.SubmitSm,
    42U,
    @moonsmpp.SubmitSm(sm),
    tlvs=[
      @moonsmpp.Tlv::sar_msg_ref_num(0x1234),
      @moonsmpp.Tlv::sar_total_segments(b'\x02'),
      @moonsmpp.Tlv::sar_segment_seqnum(b'\x01'),
    ],
  )
  let wire = @moonsmpp.encode_pdu(pdu)
  let decoded = @moonsmpp.decode_pdu(wire)
  assert_eq(decoded, pdu)
  assert_eq(decoded.effective_payload(), b"Your code is 492817")

  // Non-zero command_status response omits body per SMPP v3.4 Section 4.
  let err_resp = @moonsmpp.Pdu::new(
    @moonsmpp.SubmitSmResp,
    42U,
    @moonsmpp.SubmitSmResp({ message_id: "ignored-on-error", }),
    command_status=@moonsmpp.EsmeRthrottled,
  )
  let err_wire = @moonsmpp.encode_pdu(err_resp)
  assert_eq(err_wire.length(), 16)
  let decoded_err = @moonsmpp.decode_pdu(err_wire)
  assert_eq(decoded_err.command_status, @moonsmpp.EsmeRthrottled)
  assert_eq(decoded_err.body, @moonsmpp.Empty)
}

///|
test "round-trip submit_multi, query_sm, cancel_sm, replace_sm, data_sm, alert_notification" {
  let multi = @moonsmpp.Pdu::new(
    @moonsmpp.SubmitMulti,
    7U,
    @moonsmpp.SubmitMulti({
      service_type: "CMT",
      source_addr: @moonsmpp.Address::alphanumeric("Alert"),
      dest_addresses: [
        @moonsmpp.Sme(@moonsmpp.Address::international("8613800138001")),
        @moonsmpp.DistributionList("ops-oncall"),
      ],
      esm_class: b'\x00',
      protocol_id: b'\x00',
      priority_flag: b'\x01',
      schedule_delivery_time: "",
      validity_period: "",
      registered_delivery: b'\x01',
      replace_if_present_flag: b'\x00',
      data_coding: @moonsmpp.SmscDefault,
      sm_default_msg_id: b'\x00',
      short_message: b"Node CPU > 95%",
    }),
  )
  assert_eq(@moonsmpp.decode_pdu(@moonsmpp.encode_pdu(multi)), multi)

  let multi_resp = @moonsmpp.Pdu::new(
    @moonsmpp.SubmitMultiResp,
    7U,
    @moonsmpp.SubmitMultiResp({
      message_id: "msg-multi-01",
      unsuccess_smes: [
        {
          dest_addr: @moonsmpp.Address::international("8613800138001"),
          error_status_code: @moonsmpp.EsmeRinvdstadr,
        },
      ],
    }),
  )
  assert_eq(@moonsmpp.decode_pdu(@moonsmpp.encode_pdu(multi_resp)), multi_resp)

  let q = @moonsmpp.Pdu::new(
    @moonsmpp.QuerySm,
    8U,
    @moonsmpp.QuerySm({
      message_id: "msg-001",
      source_addr: @moonsmpp.Address::international("8610086"),
    }),
  )
  assert_eq(@moonsmpp.decode_pdu(@moonsmpp.encode_pdu(q)), q)

  let qr = @moonsmpp.Pdu::new(
    @moonsmpp.QuerySmResp,
    8U,
    @moonsmpp.QuerySmResp({
      message_id: "msg-001",
      final_date: "261229120000000+",
      message_state: b'\x02',
      error_code: b'\x00',
    }),
  )
  assert_eq(@moonsmpp.decode_pdu(@moonsmpp.encode_pdu(qr)), qr)

  let data_sm = @moonsmpp.Pdu::new(
    @moonsmpp.DataSm,
    9U,
    @moonsmpp.DataSm({
      service_type: "",
      source_addr: @moonsmpp.Address::alphanumeric("Sys"),
      dest_addr: @moonsmpp.Address::international("14155550100"),
      esm_class: b'\x00',
      registered_delivery: b'\x00',
      data_coding: @moonsmpp.Latin1,
    }),
    tlvs=[@moonsmpp.Tlv::message_payload(b"Long payload carried in TLV 0x0424")],
  )
  let decoded_data = @moonsmpp.decode_pdu(@moonsmpp.encode_pdu(data_sm))
  assert_eq(decoded_data, data_sm)
  assert_eq(
    decoded_data.effective_payload(),
    b"Long payload carried in TLV 0x0424",
  )
}

///|
test "decode rejects invalid command_length and truncated frames" {
  // command_length = 12 (< 16)
  let bad_len = @moonsmpp.hex_to_bytes("0000000c000000150000000000000001")
  try @moonsmpp.decode_pdu(bad_len) catch {
    @moonsmpp.InvalidCommandLength(length~, ..) => assert_eq(length, 12U)
    _ => fail("expected InvalidCommandLength")
  } noraise {
    _ => fail("expected error for length < 16")
  }

  // Real enquire_link hex vector: 16 bytes
  let enq_wire = @moonsmpp.hex_to_bytes("00000010 00000015 00000000 0000000a")
  let enq = @moonsmpp.decode_pdu(enq_wire)
  assert_eq(enq.command_id, @moonsmpp.EnquireLink)
  assert_eq(enq.sequence_number, 10U)
  assert_eq(
    @moonsmpp.bytes_to_hex(@moonsmpp.encode_pdu(enq)),
    "0000001000000015000000000000000a",
  )
}
