///|
test "audit_pdus checks DLR mismatch, malformed DLR, and broadcast_sm state/time rules" {
  // 1. broadcast_sm before bind + invalid broadcast times
  let early_bcast = @moonsmpp.Pdu::new(
    @moonsmpp.BroadcastSm,
    1U,
    @moonsmpp.BroadcastSm({
      service_type: "CBS",
      source_addr: @moonsmpp.Address::alphanumeric("ALERT"),
      message_id: "cbs-bad-1",
      priority_flag: b'\x01',
      schedule_delivery_time: "260230120000000+",
      validity_period: "999999999999999X",
      replace_if_present_flag: b'\x00',
      data_coding: @moonsmpp.SmscDefault,
      sm_default_msg_id: b'\x00',
    }),
  )
  // 2. Bind transceiver
  let bind_req = @moonsmpp.Pdu::new(
    @moonsmpp.BindTransceiver,
    2U,
    @moonsmpp.BindTransceiver(@moonsmpp.BindRequest::new("esme_x", "pass")),
  )
  let bind_resp = @moonsmpp.Pdu::new(
    @moonsmpp.BindTransceiverResp,
    2U,
    @moonsmpp.BindTransceiverResp({ system_id: "smsc_x", }),
  )
  // 3. DeliverSm with DLR flag and receipted_message_id mismatch
  let mismatch_dlr = @moonsmpp.Pdu::new(
    @moonsmpp.DeliverSm,
    3U,
    @moonsmpp.DeliverSm(
      @moonsmpp.ShortMessagePdu::new(
        @moonsmpp.Address::international("8613800138000"),
        @moonsmpp.Address::alphanumeric("Bank"),
        @moonsmpp.encode_gsm7_unpacked(
          "id:abc-100 sub:001 dlvrd:001 submit date:2612311000 done date:2612311001 stat:DELIVRD err:000 text:OK",
        ),
        esm_class=@moonsmpp.ESM_TYPE_SMSC_DLR,
      ),
    ),
    tlvs=[@moonsmpp.Tlv::receipted_message_id("abc-999")],
  )
  let mismatch_resp = @moonsmpp.Pdu::new(
    @moonsmpp.DeliverSmResp,
    3U,
    @moonsmpp.DeliverSmResp({ message_id: "", }),
  )
  // 4. DeliverSm with DLR flag but unparseable body
  let broken_dlr = @moonsmpp.Pdu::new(
    @moonsmpp.DeliverSm,
    4U,
    @moonsmpp.DeliverSm(
      @moonsmpp.ShortMessagePdu::new(
        @moonsmpp.Address::international("8613800138000"),
        @moonsmpp.Address::alphanumeric("Bank"),
        @moonsmpp.encode_gsm7_unpacked("not a valid receipt at all"),
        esm_class=@moonsmpp.ESM_TYPE_SMSC_DLR,
      ),
    ),
  )
  let broken_resp = @moonsmpp.Pdu::new(
    @moonsmpp.DeliverSmResp,
    4U,
    @moonsmpp.DeliverSmResp({ message_id: "", }),
  )
  let report = @moonsmpp.audit_pdus([
    early_bcast, bind_req, bind_resp, mismatch_dlr, mismatch_resp, broken_dlr, broken_resp,
  ])
  let codes = report.findings.map(f => f.code)
  assert_true(codes.contains("SMPP-STATE-BROADCAST"))
  assert_true(codes.contains("SMPP-TIME-INVALID"))
  assert_true(codes.contains("SMPP-DLR-MISMATCH"))
  assert_true(codes.contains("SMPP-DLR-MALFORMED"))
  assert_true(codes.contains("SMPP-SEQ-ORPHAN"))
  assert_eq(report.error_count, 3)
  assert_eq(report.warning_count, 2)
  let json = report.to_json_string()
  assert_true(json.contains("\"SMPP-STATE-BROADCAST\""))
  assert_true(json.contains("\"SMPP-DLR-MISMATCH\""))
  assert_true(json.contains("\"SMPP-DLR-MALFORMED\""))
}

///|
test "JSON serializers escape control characters and preserve exact dissection metadata" {
  let text_with_specials = "Quote: \"hello\" \\ slash"
  let pdu = @moonsmpp.Pdu::new(
    @moonsmpp.SubmitSm,
    77U,
    @moonsmpp.SubmitSm(
      @moonsmpp.ShortMessagePdu::new(
        @moonsmpp.Address::alphanumeric("Sender\"1"),
        @moonsmpp.Address::international("8613800138000"),
        @moonsmpp.encode_ucs2(text_with_specials),
        data_coding=@moonsmpp.Ucs2,
      ),
    ),
    tlvs=[
      @moonsmpp.Tlv::user_message_reference(0xBEEF),
      @moonsmpp.Tlv::uint8(@moonsmpp.TAG_PRIVACY_INDICATOR, b'\x09'),
    ],
  )
  let wire = @moonsmpp.encode_pdu(pdu)
  let dis = @moonsmpp.dissect_pdu(wire)
  assert_eq(dis.total_bytes, wire.length())
  assert_eq(dis.decoded_text, Some(text_with_specials))
  assert_eq(dis.tlv_issues.length(), 1)
  assert_eq(dis.tlv_issues[0].tag, @moonsmpp.TAG_PRIVACY_INDICATOR)
  let json = dis.to_json_string()
  assert_true(json.contains("\"command_id\":\"submit_sm\""))
  assert_true(json.contains("\"sequence_number\":77"))
  assert_true(json.contains("\\\"hello\\\""))
  assert_true(json.contains("\\\\ slash"))
  assert_true(json.contains("\"tlv_issues\":["))
  let table = dis.format_table()
  assert_true(table.contains("submit_sm"))
  assert_true(table.contains("[TLV-ISSUE]"))
}

///|
test "multipart SAR TLV mode splits, encodes, audits clean, and reassembles CJK out-of-order" {
  let long_cjk = "测试SAR分片重组功能：MoonSMPP支持8-bit UDH、16-bit UDH与SMPP可选TLV（sar_msg_ref_num/sar_total_segments/sar_segment_seqnum）三种长短信切分模式，确保在各类电信SMSC网关下均可无损传输与精确还原。"
  let parts = @moonsmpp.build_submit_sm_parts(
    @moonsmpp.Address::alphanumeric("SARTest"),
    @moonsmpp.Address::international("8613600136000"),
    long_cjk,
    10U,
    0x4321,
    mode=@moonsmpp.SarTlv,
  )
  assert_true(parts.length() >= 2)
  // Every SAR part must NOT set UDHI bit and must carry all 3 SAR TLVs
  for p in parts {
    if p.body is @moonsmpp.SubmitSm(sm) {
      assert_false(@moonsmpp.esm_has_udhi(sm.esm_class))
    } else {
      fail("expected SubmitSm")
    }
    assert_true(
      @moonsmpp.find_tlv(p.tlvs, @moonsmpp.TAG_SAR_MSG_REF_NUM) is Some(_),
    )
    assert_true(
      @moonsmpp.find_tlv(p.tlvs, @moonsmpp.TAG_SAR_TOTAL_SEGMENTS) is Some(_),
    )
    assert_true(
      @moonsmpp.find_tlv(p.tlvs, @moonsmpp.TAG_SAR_SEGMENT_SEQNUM) is Some(_),
    )
  }
  // Stream encode + decode + reverse-order reassembly
  let buf = Buffer(capacity=512)
  for p in parts {
    buf.write_bytesview(@moonsmpp.encode_pdu(p)[:])
  }
  let dec = @moonsmpp.StreamDecoder::new()
  let decoded = dec.feed(buf.to_bytes())
  assert_eq(decoded.length(), parts.length())
  let reasm = @moonsmpp.MultipartReassembler::new()
  let mut final_text = ""
  for i in 0..<decoded.length() {
    let idx = decoded.length() - 1 - i
    match reasm.feed(decoded[idx]) {
      Some(msg) => final_text = msg.decode_text()
      None => ()
    }
  }
  assert_eq(final_text, long_cjk)
  assert_eq(reasm.pending_count(), 0)
}

///|
test "SMPP v5.0 full cell broadcast session lifecycle dissects and audits with zero findings" {
  let bind_req = @moonsmpp.Pdu::new(
    @moonsmpp.BindTransmitter,
    1U,
    @moonsmpp.BindTransmitter(
      @moonsmpp.BindRequest::new(
        "cbs_esme",
        "v5_pass",
        system_type="CBS",
        interface_version=@moonsmpp.INTERFACE_VERSION_50,
      ),
    ),
  )
  let bind_resp = @moonsmpp.Pdu::new(
    @moonsmpp.BindTransmitterResp,
    1U,
    @moonsmpp.BindTransmitterResp({ system_id: "cbs_smsc", }),
    tlvs=[@moonsmpp.Tlv::sc_interface_version(@moonsmpp.INTERFACE_VERSION_50)],
  )
  let bcast = @moonsmpp.Pdu::new(
    @moonsmpp.BroadcastSm,
    2U,
    @moonsmpp.BroadcastSm({
      service_type: "CBS",
      source_addr: @moonsmpp.Address::alphanumeric("ALERT"),
      message_id: "cbs-900",
      priority_flag: b'\x02',
      schedule_delivery_time: "261231160000032+",
      validity_period: "000000020000000R",
      replace_if_present_flag: b'\x00',
      data_coding: @moonsmpp.SmscDefault,
      sm_default_msg_id: b'\x00',
    }),
    tlvs=[
      @moonsmpp.Tlv::new(
        @moonsmpp.TAG_BROADCAST_AREA_IDENTIFIER,
        b"\x01\x43\x4E",
      ),
      @moonsmpp.Tlv::new(@moonsmpp.TAG_BROADCAST_CONTENT_TYPE, b"\x00\x01\x00"),
      @moonsmpp.Tlv::uint16(@moonsmpp.TAG_BROADCAST_REP_NUM, 0x0002),
      @moonsmpp.Tlv::message_payload(
        @moonsmpp.encode_gsm7_unpacked("CBS Test Alert"),
      ),
    ],
  )
  let bcast_resp = @moonsmpp.Pdu::new(
    @moonsmpp.BroadcastSmResp,
    2U,
    @moonsmpp.BroadcastSmResp({ message_id: "cbs-900", }),
  )
  let query = @moonsmpp.Pdu::new(
    @moonsmpp.QueryBroadcastSm,
    3U,
    @moonsmpp.QueryBroadcastSm({
      message_id: "cbs-900",
      source_addr: @moonsmpp.Address::alphanumeric("ALERT"),
    }),
  )
  let query_resp = @moonsmpp.Pdu::new(
    @moonsmpp.QueryBroadcastSmResp,
    3U,
    @moonsmpp.QueryBroadcastSmResp({ message_id: "cbs-900", }),
    tlvs=[
      @moonsmpp.Tlv::message_state(b'\x02'),
      @moonsmpp.Tlv::uint8(@moonsmpp.TAG_BROADCAST_AREA_SUCCESS, b'\x64'),
    ],
  )
  let cancel = @moonsmpp.Pdu::new(
    @moonsmpp.CancelBroadcastSm,
    4U,
    @moonsmpp.CancelBroadcastSm({
      service_type: "CBS",
      message_id: "cbs-900",
      source_addr: @moonsmpp.Address::alphanumeric("ALERT"),
    }),
  )
  let cancel_resp = @moonsmpp.Pdu::new(
    @moonsmpp.CancelBroadcastSmResp,
    4U,
    @moonsmpp.Empty,
  )
  let trace = [
    bind_req, bind_resp, bcast, bcast_resp, query, query_resp, cancel, cancel_resp,
  ]
  // Wire round-trip + contiguous dissection invariant for every PDU in trace
  for p in trace {
    let wire = @moonsmpp.encode_pdu(p)
    let dis = @moonsmpp.dissect_pdu(wire)
    assert_eq(dis.total_bytes, wire.length())
    assert_eq(dis.tlv_issues.length(), 0)
    let mut cursor = 0
    for s in dis.spans {
      assert_eq(s.offset, cursor)
      cursor += s.length
    }
    assert_eq(cursor, wire.length())
  }
  let report = @moonsmpp.audit_pdus(trace)
  assert_eq(report.error_count, 0)
  assert_eq(report.warning_count, 0)
  assert_eq(report.findings.length(), 0)
}
