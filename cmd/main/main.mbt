///|
fn print_usage() -> Unit {
  println("moonsmpp v0.2.0 — Pure MoonBit SMPP v3.4/v5.0 Toolkit & Auditor")
  println("")
  println("Commands:")
  println(
    "  demo                          Run full ESME <-> SMSC replay & audit",
  )
  println(
    "  decode-hex <HEX>              Decode one or more hex-encoded SMPP PDUs",
  )
  println(
    "  dissect-hex <HEX>             Byte-offset wire dissection table for hex PDU(s)",
  )
  println(
    "  dissect-json <HEX>            Structured JSON byte-span dissection",
  )
  println(
    "  split <SRC> <DST> <TEXT>      Encode & segment SMS into submit_sm PDUs",
  )
  println(
    "  pack-gsm7 <TEXT>              Pack text into 3GPP TS 23.038 7-bit packed hex",
  )
  println(
    "  parse-dlr <DLR_TEXT>          Parse SMPP Appendix B Delivery Receipt",
  )
  println(
    "  parse-time <SMPP_TIME>        Parse/validate SMPP YYMMDDhhmmsstnnp timestamp",
  )
  println(
    "  audit-hex <HEX_STREAM>        Audit a hex-encoded SMPP capture stream",
  )
  println(
    "  audit-json <HEX_STREAM>       Audit a hex-encoded SMPP stream as JSON",
  )
  println(
    "  preset <1..5>                 Emit canonical hex capture stream for examples 1..5",
  )
}

///|
fn encode_trace_hex(pdus : Array[@smpp.Pdu]) -> String raise @smpp.SmppError {
  let buf = Buffer(capacity=512)
  for p in pdus {
    buf.write_bytesview(@smpp.encode_pdu(p)[:])
  }
  @smpp.bytes_to_hex(buf.to_bytes())
}

///|
fn build_preset_trace(id : String) -> Array[@smpp.Pdu] raise @smpp.SmppError {
  if id == "1" {
    // 01: Bind Transceiver + GSM-7 OTP Submit + EnquireLink + Unbind
    let bind_req = @smpp.Pdu::new(
      @smpp.BindTransceiver,
      1U,
      @smpp.BindTransceiver(
        @smpp.BindRequest::new("esme_otp", "s3cr3t", system_type="OTP"),
      ),
    )
    let bind_resp = @smpp.Pdu::new(
      @smpp.BindTransceiverResp,
      1U,
      @smpp.BindTransceiverResp({ system_id: "smsc_gw01", }),
      tlvs=[@smpp.Tlv::sc_interface_version(@smpp.INTERFACE_VERSION_34)],
    )
    let otp = @smpp.Pdu::new(
      @smpp.SubmitSm,
      2U,
      @smpp.SubmitSm(
        @smpp.ShortMessagePdu::new(
          @smpp.Address::alphanumeric("MoonSMPP"),
          @smpp.Address::international("8613800138000"),
          @smpp.encode_gsm7_unpacked(
            "Your MoonSMPP code is 849201. Valid for 5 min.",
          ),
          registered_delivery=b'\x01',
        ),
      ),
      tlvs=[@smpp.Tlv::user_message_reference(0x1042)],
    )
    let otp_resp = @smpp.Pdu::new(
      @smpp.SubmitSmResp,
      2U,
      @smpp.SubmitSmResp({ message_id: "otp-20261231-849201", }),
    )
    [
      bind_req,
      bind_resp,
      otp,
      otp_resp,
      @smpp.Pdu::enquire_link(3U),
      @smpp.Pdu::enquire_link_resp(3U),
      @smpp.Pdu::unbind(4U),
      @smpp.Pdu::unbind_resp(4U),
    ]
  } else if id == "2" {
    // 02: Chinese + Emoji UCS-2 UDH-8bit Multipart SMS
    let bind_req = @smpp.Pdu::new(
      @smpp.BindTransceiver,
      1U,
      @smpp.BindTransceiver(
        @smpp.BindRequest::new("esme_cjk", "pass_cjk", system_type="BULK"),
      ),
    )
    let bind_resp = @smpp.Pdu::new(
      @smpp.BindTransceiverResp,
      1U,
      @smpp.BindTransceiverResp({ system_id: "smsc_cn01", }),
      tlvs=[@smpp.Tlv::sc_interface_version(@smpp.INTERFACE_VERSION_34)],
    )
    let long_msg = "【MoonSMPP 长短信示例】您好，这是一条超过 70 字符的中文与数字混合通知短信，编号 #20261231-9988，系统自动按 UCS-2 编码与 8-bit UDH 协议头切分为多个分片传输并在接收端无损重组。"
    let parts = @smpp.build_submit_sm_parts(
      @smpp.Address::alphanumeric("MoonSMPP"),
      @smpp.Address::international("8613900139000"),
      long_msg,
      2U,
      0x2A,
      mode=@smpp.Udh8Bit,
    )
    let trace : Array[@smpp.Pdu] = [bind_req, bind_resp]
    for i in 0..<parts.length() {
      let part = parts[i]
      trace.push(part)
      trace.push(
        @smpp.Pdu::new(
          @smpp.SubmitSmResp,
          part.sequence_number,
          @smpp.SubmitSmResp({ message_id: "cjk-part-\{i + 1}", }),
        ),
      )
    }
    trace
  } else if id == "3" {
    // 03: SMPP v5.0 Cell Broadcast (broadcast_sm + query + cancel + v5 TLVs)
    let bind_req = @smpp.Pdu::new(
      @smpp.BindTransmitter,
      1U,
      @smpp.BindTransmitter(
        @smpp.BindRequest::new(
          "cbs_alert",
          "v5_pass",
          system_type="CBS",
          interface_version=@smpp.INTERFACE_VERSION_50,
        ),
      ),
    )
    let bind_resp = @smpp.Pdu::new(
      @smpp.BindTransmitterResp,
      1U,
      @smpp.BindTransmitterResp({ system_id: "smsc_v5_cbs", }),
      tlvs=[@smpp.Tlv::sc_interface_version(@smpp.INTERFACE_VERSION_50)],
    )
    let bcast = @smpp.Pdu::new(
      @smpp.BroadcastSm,
      2U,
      @smpp.BroadcastSm({
        service_type: "CBS",
        source_addr: @smpp.Address::alphanumeric("ALERT"),
        message_id: "cbs-2026-001",
        priority_flag: b'\x03',
        schedule_delivery_time: "261231160000032+",
        validity_period: "000000020000000R",
        replace_if_present_flag: b'\x00',
        data_coding: @smpp.SmscDefault,
        sm_default_msg_id: b'\x00',
      }),
      tlvs=[
        @smpp.Tlv::new(
          @smpp.TAG_BROADCAST_AREA_IDENTIFIER,
          b"\x01\x43\x4E\x2D\x53\x48",
        ),
        @smpp.Tlv::new(@smpp.TAG_BROADCAST_CONTENT_TYPE, b"\x00\x01\x00"),
        @smpp.Tlv::uint16(@smpp.TAG_BROADCAST_REP_NUM, 0x0003),
        @smpp.Tlv::new(@smpp.TAG_BROADCAST_FREQUENCY_INTERVAL, b"\x09\x00\x05"),
        @smpp.Tlv::c_string(@smpp.TAG_BROADCAST_END_TIME, "261231180000032+"),
        @smpp.Tlv::message_payload(
          @smpp.encode_gsm7_unpacked(
            "WEATHER ADVISORY: Heavy rain expected in Sector SH-01.",
          ),
        ),
      ],
    )
    let bcast_resp = @smpp.Pdu::new(
      @smpp.BroadcastSmResp,
      2U,
      @smpp.BroadcastSmResp({ message_id: "cbs-2026-001", }),
    )
    let query = @smpp.Pdu::new(
      @smpp.QueryBroadcastSm,
      3U,
      @smpp.QueryBroadcastSm({
        message_id: "cbs-2026-001",
        source_addr: @smpp.Address::alphanumeric("ALERT"),
      }),
    )
    let query_resp = @smpp.Pdu::new(
      @smpp.QueryBroadcastSmResp,
      3U,
      @smpp.QueryBroadcastSmResp({ message_id: "cbs-2026-001", }),
      tlvs=[
        @smpp.Tlv::message_state(b'\x02'),
        @smpp.Tlv::uint8(@smpp.TAG_BROADCAST_AREA_SUCCESS, b'\x64'),
      ],
    )
    let cancel = @smpp.Pdu::new(
      @smpp.CancelBroadcastSm,
      4U,
      @smpp.CancelBroadcastSm({
        service_type: "CBS",
        message_id: "cbs-2026-001",
        source_addr: @smpp.Address::alphanumeric("ALERT"),
      }),
    )
    let cancel_resp = @smpp.Pdu::new(
      @smpp.CancelBroadcastSmResp,
      4U,
      @smpp.Empty,
    )
    [
      bind_req, bind_resp, bcast, bcast_resp, query, query_resp, cancel, cancel_resp,
    ]
  } else if id == "4" {
    // 04: Submit + Appendix B Delivery Receipt (DLR) Reconciliation
    let bind_req = @smpp.Pdu::new(
      @smpp.BindTransceiver,
      1U,
      @smpp.BindTransceiver(
        @smpp.BindRequest::new("esme_dlr", "dlr_pass", system_type="TRX"),
      ),
    )
    let bind_resp = @smpp.Pdu::new(
      @smpp.BindTransceiverResp,
      1U,
      @smpp.BindTransceiverResp({ system_id: "smsc_dlr", }),
      tlvs=[@smpp.Tlv::sc_interface_version(@smpp.INTERFACE_VERSION_34)],
    )
    let submit = @smpp.Pdu::new(
      @smpp.SubmitSm,
      2U,
      @smpp.SubmitSm(
        @smpp.ShortMessagePdu::new(
          @smpp.Address::alphanumeric("BankAuth"),
          @smpp.Address::international("8613800138000"),
          @smpp.encode_gsm7_unpacked("Payment #9082 confirmed."),
          validity_period="000001000000000R",
          registered_delivery=b'\x01',
        ),
      ),
    )
    let submit_resp = @smpp.Pdu::new(
      @smpp.SubmitSmResp,
      2U,
      @smpp.SubmitSmResp({ message_id: "msg-20261231-001", }),
    )
    let dlr_text = "id:msg-20261231-001 sub:001 dlvrd:001 submit date:2612311600 done date:2612311601 stat:DELIVRD err:000 text:Payment #9082"
    let deliver = @smpp.Pdu::new(
      @smpp.DeliverSm,
      10U,
      @smpp.DeliverSm(
        @smpp.ShortMessagePdu::new(
          @smpp.Address::international("8613800138000"),
          @smpp.Address::alphanumeric("BankAuth"),
          @smpp.encode_gsm7_unpacked(dlr_text),
          esm_class=@smpp.ESM_TYPE_SMSC_DLR,
        ),
      ),
      tlvs=[
        @smpp.Tlv::receipted_message_id("msg-20261231-001"),
        @smpp.Tlv::message_state(b'\x02'),
        @smpp.Tlv::network_error_code(b'\x03', 0x0000),
      ],
    )
    let deliver_resp = @smpp.Pdu::new(
      @smpp.DeliverSmResp,
      10U,
      @smpp.DeliverSmResp({ message_id: "", }),
    )
    [bind_req, bind_resp, submit, submit_resp, deliver, deliver_resp]
  } else {
    // 05: Non-Compliant Gateway Trace (triggers multiple audit rules)
    let early_submit = @smpp.Pdu::new(
      @smpp.SubmitSm,
      1U,
      @smpp.SubmitSm(
        @smpp.ShortMessagePdu::new(
          @smpp.Address::alphanumeric("Rogue"),
          @smpp.Address::international("8613800138000"),
          @smpp.encode_gsm7_unpacked("Sent before bind!"),
        ),
      ),
    )
    let bind_req = @smpp.Pdu::new(
      @smpp.BindTransceiver,
      2U,
      @smpp.BindTransceiver(@smpp.BindRequest::new("esme_bad", "weak")),
    )
    let bind_resp = @smpp.Pdu::new(
      @smpp.BindTransceiverResp,
      2U,
      @smpp.BindTransceiverResp({ system_id: "smsc_audit", }),
    )
    let bad_submit = @smpp.Pdu::new(
      @smpp.SubmitSm,
      3U,
      @smpp.SubmitSm(
        @smpp.ShortMessagePdu::new(
          @smpp.Address::alphanumeric("BadGW"),
          @smpp.Address::international("8613800138000"),
          @smpp.encode_gsm7_unpacked("Inline text"),
          schedule_delivery_time="260230120000000+",
        ),
      ),
      tlvs=[
        @smpp.Tlv::message_payload(@smpp.encode_gsm7_unpacked("Duplicate TLV")),
        @smpp.Tlv::user_message_reference(0x0001),
        @smpp.Tlv::user_message_reference(0x0002),
        @smpp.Tlv::uint8(@smpp.TAG_PRIVACY_INDICATOR, b'\x09'),
      ],
    )
    let bad_submit_resp = @smpp.Pdu::new(
      @smpp.SubmitSmResp,
      3U,
      @smpp.SubmitSmResp({ message_id: "bad-003", }),
    )
    let bad_dlr = @smpp.Pdu::new(
      @smpp.DeliverSm,
      4U,
      @smpp.DeliverSm(
        @smpp.ShortMessagePdu::new(
          @smpp.Address::international("8613800138000"),
          @smpp.Address::alphanumeric("BadGW"),
          @smpp.encode_gsm7_unpacked(
            "id:bad-003 sub:001 dlvrd:001 submit date:2612311600 done date:2612311601 stat:DELIVRD err:000 text:Mismatch",
          ),
          esm_class=@smpp.ESM_TYPE_SMSC_DLR,
        ),
      ),
      tlvs=[@smpp.Tlv::receipted_message_id("wrong-id-999")],
    )
    let bad_dlr_resp = @smpp.Pdu::new(
      @smpp.DeliverSmResp,
      4U,
      @smpp.DeliverSmResp({ message_id: "", }),
    )
    let orphan_enq = @smpp.Pdu::enquire_link(5U)
    [
      early_submit, bind_req, bind_resp, bad_submit, bad_submit_resp, bad_dlr, bad_dlr_resp,
      orphan_enq,
    ]
  }
}

///|
fn describe_pdu(idx : Int32, pdu : @smpp.Pdu) -> String {
  let base = "#\{idx} \{pdu.command_id.name()} seq=\{pdu.sequence_number} status=\{pdu.command_status.name()} tlvs=\{pdu.tlvs.length()}"
  match pdu.body {
    @smpp.BindTransceiver(b)
    | @smpp.BindTransmitter(b)
    | @smpp.BindReceiver(b) =>
      "\{base} system_id=\{b.system_id} ver=0x\{@smpp.bytes_to_hex(Bytes::from_array([b.interface_version]))}"
    @smpp.BindTransceiverResp(b)
    | @smpp.BindTransmitterResp(b)
    | @smpp.BindReceiverResp(b) => "\{base} system_id=\{b.system_id}"
    @smpp.SubmitSm(sm) | @smpp.DeliverSm(sm) => {
      let dlr_tag = if @smpp.esm_is_delivery_receipt(sm.esm_class) {
        " [DLR]"
      } else {
        ""
      }
      let udhi_tag = if @smpp.esm_has_udhi(sm.esm_class) {
        " [UDHI]"
      } else {
        ""
      }
      "\{base}\{dlr_tag}\{udhi_tag} \{sm.source_addr.addr} -> \{sm.dest_addr.addr} payload=\{pdu.effective_payload().length()}B"
    }
    @smpp.SubmitSmResp(m)
    | @smpp.DeliverSmResp(m)
    | @smpp.DataSmResp(m)
    | @smpp.BroadcastSmResp(m)
    | @smpp.QueryBroadcastSmResp(m) => "\{base} message_id=\{m.message_id}"
    @smpp.BroadcastSm(b) =>
      "\{base} [v5 Broadcast] \{b.source_addr.addr} msg_id=\{b.message_id}"
    _ => base
  }
}

///|
fn run_demo() -> Unit raise @smpp.SmppError {
  println("=== moonsmpp End-to-End Sans-I/O ESME <-> SMSC Replay ===")
  let esme = @smpp.Session::new(
    @smpp.Esme,
    config={
      max_window: 16,
      enquire_link_interval_ms: 30000L,
      request_timeout_ms: 10000L,
      system_id: "esme_demo",
    },
    now_ms=0L,
  )
  let smsc = @smpp.Session::new(
    @smpp.Smsc,
    config={
      max_window: 16,
      enquire_link_interval_ms: 30000L,
      request_timeout_ms: 10000L,
      system_id: "smsc_core",
    },
    now_ms=0L,
  )
  let trace : Array[@smpp.Pdu] = []

  // 1. Bind Transceiver
  let bind_req = esme.send_bind(
    @smpp.BindTransceiver,
    @smpp.BindRequest::new("esme_demo", "pass123", system_type="OTP"),
    100L,
  )
  trace.push(bind_req)
  let smsc_bind = smsc.receive_pdu(bind_req, 110L)
  let bind_resp = smsc_bind.outgoing[0]
  trace.push(bind_resp)
  ignore(esme.receive_pdu(bind_resp, 120L))

  // 2. Build multipart Chinese UCS-2 submit_sm PDUs, stream in 17-byte TCP chunks
  let long_msg = "【MoonSMPP 演示】您的企业短信通道已通过 SMPP v3.4 联调测试。本条长短信包含中英文与编号 #20261231，会自动按 UCS-2 与 8-bit UDH 切分并在 SMSC 端乱序重组验收。"
  let parts = @smpp.build_submit_sm_parts(
    @smpp.Address::alphanumeric("MoonSMPP"),
    @smpp.Address::international("8613800138000"),
    long_msg,
    0U,
    0x2A,
    mode=@smpp.Udh8Bit,
  )
  let wire_buf = Buffer(capacity=512)
  let sent_parts : Array[@smpp.Pdu] = []
  for part in parts {
    let queued = esme.send_request(part, 200L)
    sent_parts.push(queued)
    trace.push(queued)
    wire_buf.write_bytesview(@smpp.encode_pdu(queued)[:])
  }
  let combined_wire = wire_buf.to_bytes()
  let decoder = @smpp.StreamDecoder::new()
  let received_on_wire : Array[@smpp.Pdu] = []
  let mut off = 0
  while off < combined_wire.length() {
    let take = if off + 17 <= combined_wire.length() {
      17
    } else {
      combined_wire.length() - off
    }
    let chunk = Bytes::makei(take, i => combined_wire[off + i])
    for p in decoder.feed(chunk) {
      received_on_wire.push(p)
    }
    off += take
  }

  // 3. SMSC acknowledges each submit_sm and reassembles out-of-order
  let reassembler = @smpp.MultipartReassembler::new()
  let mut last_msg_id = ""
  for p in received_on_wire {
    let step = smsc.receive_pdu(p, 250L)
    let resp = step.outgoing[0]
    trace.push(resp)
    ignore(esme.receive_pdu(resp, 260L))
    if resp.body is @smpp.SubmitSmResp(m) {
      last_msg_id = m.message_id
    }
  }
  let mut reassembled_text = ""
  for i in 0..<received_on_wire.length() {
    let rev = received_on_wire.length() - 1 - i
    match reassembler.feed(received_on_wire[rev]) {
      Some(msg) => reassembled_text = msg.decode_text()
      None => ()
    }
  }

  // 4. SMSC delivers Delivery Receipt (DLR) back to ESME
  let dlr_body : @smpp.DeliveryReceipt = {
    id: last_msg_id,
    sub: "001",
    dlvrd: "001",
    submit_date: "2612311600",
    done_date: "2612311601",
    stat: @smpp.Delivered,
    err: "000",
    text: "MoonSMPP OK",
    tlv_message_id: None,
    tlv_message_state: None,
  }
  let deliver_pdu = smsc.send_request(
    @smpp.Pdu::new(
      @smpp.DeliverSm,
      0U,
      @smpp.DeliverSm(
        @smpp.ShortMessagePdu::new(
          @smpp.Address::international("8613800138000"),
          @smpp.Address::alphanumeric("MoonSMPP"),
          @smpp.encode_gsm7_unpacked(dlr_body.format()),
          esm_class=@smpp.ESM_TYPE_SMSC_DLR,
        ),
      ),
      tlvs=[
        @smpp.Tlv::receipted_message_id(last_msg_id),
        @smpp.Tlv::message_state(b'\x02'),
      ],
    ),
    400L,
  )
  trace.push(deliver_pdu)
  let esme_dlr_step = esme.receive_pdu(deliver_pdu, 410L)
  let deliver_resp = esme_dlr_step.outgoing[0]
  trace.push(deliver_resp)
  ignore(smsc.receive_pdu(deliver_resp, 420L))

  // 5. Idle keepalive (enquire_link) + Unbind
  let tick_step = esme.tick(31000L)
  let enq = tick_step.outgoing[0]
  trace.push(enq)
  let smsc_enq = smsc.receive_pdu(enq, 31010L)
  trace.push(smsc_enq.outgoing[0])
  ignore(esme.receive_pdu(smsc_enq.outgoing[0], 31020L))

  let unb = esme.send_request(@smpp.Pdu::unbind(0U), 32000L)
  trace.push(unb)
  let smsc_unb = smsc.receive_pdu(unb, 32010L)
  trace.push(smsc_unb.outgoing[0])
  ignore(esme.receive_pdu(smsc_unb.outgoing[0], 32020L))

  for i in 0..<trace.length() {
    println(describe_pdu(i, trace[i]))
  }
  println("Reassembled (\{sent_parts.length()} segments): \{reassembled_text}")
  let report = @smpp.audit_pdus(trace)
  println(report.format_text())
}

///|
fn main {
  let args = @env.args()
  try {
    if args.length() <= 1 || args[1] == "demo" {
      run_demo()
    } else if args[1] == "decode-hex" && args.length() >= 3 {
      let bytes = @smpp.hex_to_bytes(args[2])
      let dec = @smpp.StreamDecoder::new()
      let pdus = dec.feed(bytes)
      for i in 0..<pdus.length() {
        println(describe_pdu(i, pdus[i]))
      }
      if dec.buffered_len() > 0 {
        println("Warning: \{dec.buffered_len()} trailing undecoded bytes")
      }
    } else if args[1] == "dissect-hex" && args.length() >= 3 {
      let bytes = @smpp.hex_to_bytes(args[2])
      let dec = @smpp.StreamDecoder::new()
      let pdus = dec.feed(bytes)
      for p in pdus {
        let dis = @smpp.dissect_pdu(@smpp.encode_pdu(p))
        println(dis.format_table())
      }
    } else if args[1] == "dissect-json" && args.length() >= 3 {
      let bytes = @smpp.hex_to_bytes(args[2])
      let dis = @smpp.dissect_pdu(bytes)
      println(dis.to_json_string())
    } else if args[1] == "split" && args.length() >= 5 {
      let src = @smpp.Address::alphanumeric(args[2])
      let dst = @smpp.Address::international(args[3])
      let text = args[4]
      let coding = @smpp.choose_data_coding(text)
      let parts = @smpp.build_submit_sm_parts(src, dst, text, 1U, 0x01)
      println("DataCoding: \{coding.to_byte()} | Segments: \{parts.length()}")
      for i in 0..<parts.length() {
        let wire = @smpp.encode_pdu(parts[i])
        println(
          "Part \{i + 1} (\{wire.length()}B): \{@smpp.bytes_to_hex(wire)}",
        )
      }
    } else if args[1] == "pack-gsm7" && args.length() >= 3 {
      let (packed, septets) = @smpp.encode_gsm7_packed(args[2])
      println(
        "septets=\{septets} bytes=\{packed.length()} hex=\{@smpp.bytes_to_hex(packed)}",
      )
    } else if args[1] == "parse-dlr" && args.length() >= 3 {
      let dlr = @smpp.parse_dlr(args[2])
      println(dlr.to_json_string())
    } else if args[1] == "parse-time" && args.length() >= 3 {
      let t = @smpp.parse_smpp_time(args[2])
      println("wire=\{t.format_wire()} iso=\{t.format_iso()}")
    } else if args[1] == "audit-hex" && args.length() >= 3 {
      let bytes = @smpp.hex_to_bytes(args[2])
      let dec = @smpp.StreamDecoder::new()
      let pdus = dec.feed(bytes)
      let report = @smpp.audit_pdus(pdus)
      println(report.format_text())
    } else if args[1] == "audit-json" && args.length() >= 3 {
      let bytes = @smpp.hex_to_bytes(args[2])
      let dec = @smpp.StreamDecoder::new()
      let pdus = dec.feed(bytes)
      let report = @smpp.audit_pdus(pdus)
      println(report.to_json_string())
    } else if args[1] == "preset" && args.length() >= 3 {
      let trace = build_preset_trace(args[2])
      println(encode_trace_hex(trace))
    } else {
      print_usage()
    }
  } catch {
    err => println("Error: \{Debug::to_repr(err)}")
  }
}
