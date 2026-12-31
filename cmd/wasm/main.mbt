///|
let input_buf : StringBuilder = StringBuilder()

///|
let last_json : Ref[Bytes] = Ref(b"")

///|
let last_error : Ref[Bytes] = Ref(b"")

///|
fn set_ok_json(json : String) -> Int32 {
  last_json.val = @utf8.encode(json)
  last_error.val = b""
  1
}

///|
fn set_err_msg(msg : String) -> Int32 {
  last_json.val = b""
  last_error.val = @utf8.encode(msg)
  0
}

///|
fn json_escape(sb : StringBuilder, s : String) -> Unit {
  sb.write_char('"')
  for ch in s {
    match ch {
      '"' => sb.write_string("\\\"")
      '\\' => sb.write_string("\\\\")
      '\n' => sb.write_string("\\n")
      '\r' => sb.write_string("\\r")
      '\t' => sb.write_string("\\t")
      _ => {
        let code = ch.to_int()
        if code < 0x20 {
          sb.write_string("\\u00")
          let hex_digits = "0123456789abcdef"
          let hi = (code >> 4) & 0xF
          let lo = code & 0xF
          sb.write_char(hex_digits[hi].to_int().unsafe_to_char())
          sb.write_char(hex_digits[lo].to_int().unsafe_to_char())
        } else {
          sb.write_char(ch)
        }
      }
    }
  }
  sb.write_char('"')
}

///|
fn build_trace_result_json(
  pdus : Array[@smpp.Pdu],
  trailing_bytes : Int32,
  wire_hex : String,
) -> String raise @smpp.SmppError {
  let sb = StringBuilder()
  sb.write_string(
    "{\"pdu_count\":\{pdus.length()},\"trailing_bytes\":\{trailing_bytes},\"wire_hex\":",
  )
  json_escape(sb, wire_hex)
  sb.write_string(",\"pdus\":[")
  for i in 0..<pdus.length() {
    if i > 0 {
      sb.write_char(',')
    }
    let wire = @smpp.encode_pdu(pdus[i])
    let dis = @smpp.dissect_pdu(wire)
    sb.write_string(dis.to_json_string())
  }
  sb.write_string("],\"reassembled\":[")
  let reasm = @smpp.MultipartReassembler::new()
  let mut reasm_count = 0
  for p in pdus {
    match p.body {
      @smpp.SubmitSm(_) | @smpp.DeliverSm(_) =>
        try reasm.feed(p) catch {
          _ => ()
        } noraise {
          Some(msg) =>
            if msg.total_parts > 1 {
              let decoded = try msg.decode_text() catch {
                _ => "[binary \{msg.payload.length()} bytes]"
              } noraise {
                t => t
              }
              if reasm_count > 0 {
                sb.write_char(',')
              }
              reasm_count += 1
              sb.write_string("{\"source\":")
              json_escape(sb, msg.source_addr.addr)
              sb.write_string(",\"dest\":")
              json_escape(sb, msg.dest_addr.addr)
              sb.write_string(",\"parts\":\{msg.total_parts},\"text\":")
              json_escape(sb, decoded)
              sb.write_char('}')
            }
          None => ()
        }
      _ => ()
    }
  }
  sb.write_string("],\"audit\":")
  let report = @smpp.audit_pdus(pdus)
  sb.write_string(report.to_json_string())
  sb.write_char('}')
  sb.to_string()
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
fn build_preset(
  id : Int32,
) -> (String, String, Array[@smpp.Pdu]) raise @smpp.SmppError {
  if id == 1 {
    let trace : Array[@smpp.Pdu] = [
      @smpp.Pdu::new(
        @smpp.BindTransceiver,
        1U,
        @smpp.BindTransceiver(
          @smpp.BindRequest::new("esme_otp", "s3cr3t", system_type="OTP"),
        ),
      ),
      @smpp.Pdu::new(
        @smpp.BindTransceiverResp,
        1U,
        @smpp.BindTransceiverResp({ system_id: "smsc_gw01", }),
        tlvs=[@smpp.Tlv::sc_interface_version(@smpp.INTERFACE_VERSION_34)],
      ),
      @smpp.Pdu::new(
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
      ),
      @smpp.Pdu::new(
        @smpp.SubmitSmResp,
        2U,
        @smpp.SubmitSmResp({ message_id: "otp-20261231-849201", }),
      ),
      @smpp.Pdu::enquire_link(3U),
      @smpp.Pdu::enquire_link_resp(3U),
      @smpp.Pdu::unbind(4U),
      @smpp.Pdu::unbind_resp(4U),
    ]
    (
      "01 · Bind + GSM-7 OTP Lifecycle", "SMPP v3.4 clean session: bind_transceiver, OTP submit_sm with TLVs, enquire_link keepalive, and unbind.",
      trace,
    )
  } else if id == 2 {
    let long_msg = "【MoonSMPP 长短信示例】您好，这是一条超过 70 字符的中文与数字混合通知短信，编号 #20261231-9988，系统自动按 UCS-2 编码与 8-bit UDH 协议头切分为多个分片传输并在接收端无损重组。"
    let parts = @smpp.build_submit_sm_parts(
      @smpp.Address::alphanumeric("MoonSMPP"),
      @smpp.Address::international("8613900139000"),
      long_msg,
      2U,
      0x2A,
      mode=@smpp.Udh8Bit,
    )
    let trace : Array[@smpp.Pdu] = [
      @smpp.Pdu::new(
        @smpp.BindTransceiver,
        1U,
        @smpp.BindTransceiver(
          @smpp.BindRequest::new("esme_cjk", "pass_cjk", system_type="BULK"),
        ),
      ),
      @smpp.Pdu::new(
        @smpp.BindTransceiverResp,
        1U,
        @smpp.BindTransceiverResp({ system_id: "smsc_cn01", }),
        tlvs=[@smpp.Tlv::sc_interface_version(@smpp.INTERFACE_VERSION_34)],
      ),
    ]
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
    (
      "02 · Chinese UCS-2 UDH Multipart", "Long Chinese SMS auto-split into 2 UCS-2 segments with 8-bit UDH concatenation headers and live reassembly.",
      trace,
    )
  } else if id == 3 {
    let trace : Array[@smpp.Pdu] = [
      @smpp.Pdu::new(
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
      ),
      @smpp.Pdu::new(
        @smpp.BindTransmitterResp,
        1U,
        @smpp.BindTransmitterResp({ system_id: "smsc_v5_cbs", }),
        tlvs=[@smpp.Tlv::sc_interface_version(@smpp.INTERFACE_VERSION_50)],
      ),
      @smpp.Pdu::new(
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
          @smpp.Tlv::new(
            @smpp.TAG_BROADCAST_FREQUENCY_INTERVAL,
            b"\x09\x00\x05",
          ),
          @smpp.Tlv::c_string(@smpp.TAG_BROADCAST_END_TIME, "261231180000032+"),
          @smpp.Tlv::message_payload(
            @smpp.encode_gsm7_unpacked(
              "WEATHER ADVISORY: Heavy rain expected in Sector SH-01.",
            ),
          ),
        ],
      ),
      @smpp.Pdu::new(
        @smpp.BroadcastSmResp,
        2U,
        @smpp.BroadcastSmResp({ message_id: "cbs-2026-001", }),
      ),
      @smpp.Pdu::new(
        @smpp.QueryBroadcastSm,
        3U,
        @smpp.QueryBroadcastSm({
          message_id: "cbs-2026-001",
          source_addr: @smpp.Address::alphanumeric("ALERT"),
        }),
      ),
      @smpp.Pdu::new(
        @smpp.QueryBroadcastSmResp,
        3U,
        @smpp.QueryBroadcastSmResp({ message_id: "cbs-2026-001", }),
        tlvs=[
          @smpp.Tlv::message_state(b'\x02'),
          @smpp.Tlv::uint8(@smpp.TAG_BROADCAST_AREA_SUCCESS, b'\x64'),
        ],
      ),
      @smpp.Pdu::new(
        @smpp.CancelBroadcastSm,
        4U,
        @smpp.CancelBroadcastSm({
          service_type: "CBS",
          message_id: "cbs-2026-001",
          source_addr: @smpp.Address::alphanumeric("ALERT"),
        }),
      ),
      @smpp.Pdu::new(@smpp.CancelBroadcastSmResp, 4U, @smpp.Empty),
    ]
    (
      "03 · SMPP v5.0 Cell Broadcast", "SMPP v5.0 broadcast_sm, query_broadcast_sm, and cancel_broadcast_sm with 6 CBS TLVs.",
      trace,
    )
  } else if id == 4 {
    let dlr_text = "id:msg-20261231-001 sub:001 dlvrd:001 submit date:2612311600 done date:2612311601 stat:DELIVRD err:000 text:Payment #9082"
    let trace : Array[@smpp.Pdu] = [
      @smpp.Pdu::new(
        @smpp.BindTransceiver,
        1U,
        @smpp.BindTransceiver(
          @smpp.BindRequest::new("esme_dlr", "dlr_pass", system_type="TRX"),
        ),
      ),
      @smpp.Pdu::new(
        @smpp.BindTransceiverResp,
        1U,
        @smpp.BindTransceiverResp({ system_id: "smsc_dlr", }),
        tlvs=[@smpp.Tlv::sc_interface_version(@smpp.INTERFACE_VERSION_34)],
      ),
      @smpp.Pdu::new(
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
      ),
      @smpp.Pdu::new(
        @smpp.SubmitSmResp,
        2U,
        @smpp.SubmitSmResp({ message_id: "msg-20261231-001", }),
      ),
      @smpp.Pdu::new(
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
      ),
      @smpp.Pdu::new(
        @smpp.DeliverSmResp,
        10U,
        @smpp.DeliverSmResp({ message_id: "", }),
      ),
    ]
    (
      "04 · Submit + DLR Reconciliation", "SMS with relative validity period and correlated SMSC Appendix B delivery receipt + network_error_code TLV.",
      trace,
    )
  } else {
    let trace : Array[@smpp.Pdu] = [
      @smpp.Pdu::new(
        @smpp.SubmitSm,
        1U,
        @smpp.SubmitSm(
          @smpp.ShortMessagePdu::new(
            @smpp.Address::alphanumeric("Rogue"),
            @smpp.Address::international("8613800138000"),
            @smpp.encode_gsm7_unpacked("Sent before bind!"),
          ),
        ),
      ),
      @smpp.Pdu::new(
        @smpp.BindTransceiver,
        2U,
        @smpp.BindTransceiver(@smpp.BindRequest::new("esme_bad", "weak")),
      ),
      @smpp.Pdu::new(
        @smpp.BindTransceiverResp,
        2U,
        @smpp.BindTransceiverResp({ system_id: "smsc_audit", }),
      ),
      @smpp.Pdu::new(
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
          @smpp.Tlv::message_payload(
            @smpp.encode_gsm7_unpacked("Duplicate TLV"),
          ),
          @smpp.Tlv::user_message_reference(0x0001),
          @smpp.Tlv::user_message_reference(0x0002),
          @smpp.Tlv::uint8(@smpp.TAG_PRIVACY_INDICATOR, b'\x09'),
        ],
      ),
      @smpp.Pdu::new(
        @smpp.SubmitSmResp,
        3U,
        @smpp.SubmitSmResp({ message_id: "bad-003", }),
      ),
      @smpp.Pdu::new(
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
      ),
      @smpp.Pdu::new(
        @smpp.DeliverSmResp,
        4U,
        @smpp.DeliverSmResp({ message_id: "", }),
      ),
      @smpp.Pdu::enquire_link(5U),
    ]
    (
      "05 · Non-Compliant Gateway Audit", "Real-world protocol violations: pre-bind submit, duplicate/out-of-range TLVs, Feb 30 timestamp, payload conflict, DLR ID mismatch, orphan request.",
      trace,
    )
  }
}

///|
#export_name("smpp_input_reset")
pub fn smpp_input_reset() -> Unit {
  input_buf.reset()
}

///|
#export_name("smpp_input_push_char")
pub fn smpp_input_push_char(code : Int32) -> Unit {
  input_buf.write_char(code.unsafe_to_char())
}

///|
#export_name("smpp_dissect_hex")
pub fn smpp_dissect_hex() -> Int32 {
  let raw = input_buf.to_string()
  try {
    let bytes = @smpp.hex_to_bytes(raw)
    if bytes.length() == 0 {
      return set_err_msg(
        "Empty hex input. Paste one or more SMPP PDU hex frames.",
      )
    }
    let dec = @smpp.StreamDecoder::new()
    let pdus = dec.feed(bytes)
    let json = build_trace_result_json(
      pdus,
      dec.buffered_len(),
      @smpp.bytes_to_hex(bytes),
    )
    set_ok_json(json)
  } catch {
    err => set_err_msg(Debug::to_repr(err).to_string())
  }
}

///|
#export_name("smpp_preset")
pub fn smpp_preset(preset_id : Int32) -> Int32 {
  try {
    let (title, desc, trace) = build_preset(preset_id)
    let hex = encode_trace_hex(trace)
    let sb = StringBuilder()
    sb.write_string("{\"id\":\{preset_id},\"title\":")
    json_escape(sb, title)
    sb.write_string(",\"description\":")
    json_escape(sb, desc)
    sb.write_string(",\"trace\":")
    sb.write_string(build_trace_result_json(trace, 0, hex))
    sb.write_char('}')
    set_ok_json(sb.to_string())
  } catch {
    err => set_err_msg(Debug::to_repr(err).to_string())
  }
}

///|
#export_name("smpp_run_demo_replay")
pub fn smpp_run_demo_replay() -> Int32 {
  try {
    let esme = @smpp.Session::new(
      @smpp.Esme,
      config={
        max_window: 16,
        enquire_link_interval_ms: 30000L,
        request_timeout_ms: 10000L,
        system_id: "esme_studio",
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
    let bind_req = esme.send_bind(
      @smpp.BindTransceiver,
      @smpp.BindRequest::new("esme_studio", "pass123", system_type="OTP"),
      100L,
    )
    trace.push(bind_req)
    let smsc_bind = smsc.receive_pdu(bind_req, 110L)
    trace.push(smsc_bind.outgoing[0])
    ignore(esme.receive_pdu(smsc_bind.outgoing[0], 120L))

    let long_msg = "【MoonSMPP Studio】在浏览器 WebAssembly (wasm-gc) 中实时运行纯 MoonBit Sans-I/O 状态机：自动切分中文长短信、按 17 字节 TCP 分片流式解码、乱序重组并核验 DLR 回执。"
    let parts = @smpp.build_submit_sm_parts(
      @smpp.Address::alphanumeric("MoonSMPP"),
      @smpp.Address::international("8613800138000"),
      long_msg,
      0U,
      0x42,
      mode=@smpp.Udh8Bit,
    )
    let wire_buf = Buffer(capacity=512)
    for part in parts {
      let queued = esme.send_request(part, 200L)
      trace.push(queued)
      wire_buf.write_bytesview(@smpp.encode_pdu(queued)[:])
    }
    let combined = wire_buf.to_bytes()
    let dec = @smpp.StreamDecoder::new()
    let streamed : Array[@smpp.Pdu] = []
    let mut off = 0
    while off < combined.length() {
      let take = if off + 17 <= combined.length() {
        17
      } else {
        combined.length() - off
      }
      let chunk = Bytes::makei(take, i => combined[off + i])
      for p in dec.feed(chunk) {
        streamed.push(p)
      }
      off += take
    }
    let mut last_id = ""
    for p in streamed {
      let step = smsc.receive_pdu(p, 250L)
      let resp = step.outgoing[0]
      trace.push(resp)
      ignore(esme.receive_pdu(resp, 260L))
      if resp.body is @smpp.SubmitSmResp(m) {
        last_id = m.message_id
      }
    }
    let dlr_body : @smpp.DeliveryReceipt = {
      id: last_id,
      sub: "001",
      dlvrd: "001",
      submit_date: "2612311600",
      done_date: "2612311601",
      stat: @smpp.Delivered,
      err: "000",
      text: "WASM Studio OK",
      tlv_message_id: None,
      tlv_message_state: None,
    }
    let deliver = smsc.send_request(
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
          @smpp.Tlv::receipted_message_id(last_id),
          @smpp.Tlv::message_state(b'\x02'),
        ],
      ),
      400L,
    )
    trace.push(deliver)
    let esme_dlr = esme.receive_pdu(deliver, 410L)
    trace.push(esme_dlr.outgoing[0])
    ignore(smsc.receive_pdu(esme_dlr.outgoing[0], 420L))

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

    let hex = encode_trace_hex(trace)
    set_ok_json(build_trace_result_json(trace, 0, hex))
  } catch {
    err => set_err_msg(Debug::to_repr(err).to_string())
  }
}

///|
#export_name("smpp_split_sms")
pub fn smpp_split_sms(mode_code : Int32) -> Int32 {
  let raw = input_buf.to_string()
  let mut src = "MoonSMPP"
  let mut dst = "8613800138000"
  let mut msg = raw
  // Parse "src\ndst\nmessage..." if at least two newlines exist
  let mut first_nl = -1
  let mut second_nl = -1
  for i in 0..<raw.length() {
    if raw[i] == '\n' {
      if first_nl < 0 {
        first_nl = i
      } else if second_nl < 0 {
        second_nl = i
        break
      }
    }
  }
  if first_nl >= 0 && second_nl > first_nl {
    let s1 = raw[:first_nl].to_owned()
    let s2 = raw[first_nl + 1:second_nl].to_owned()
    let s3 = raw[second_nl + 1:].to_owned()
    if s1.length() > 0 {
      src = s1
    }
    if s2.length() > 0 {
      dst = s2
    }
    msg = s3
  }
  let mode : @smpp.SplitMode = if mode_code == 1 {
    @smpp.Udh16Bit
  } else if mode_code == 2 {
    @smpp.SarTlv
  } else {
    @smpp.Udh8Bit
  }
  let mode_label = if mode_code == 1 {
    "UDH-16bit"
  } else if mode_code == 2 {
    "SAR-TLV"
  } else {
    "UDH-8bit"
  }
  try {
    let coding = @smpp.choose_data_coding(msg)
    let can_gsm7 = @smpp.can_encode_gsm7(msg)
    let septets = match @smpp.gsm7_septet_count(msg) {
      Some(n) => n
      None => -1
    }
    let (packed_hex, packed_bytes) = if can_gsm7 {
      let (p, _) = @smpp.encode_gsm7_packed(msg)
      (@smpp.bytes_to_hex(p), p.length())
    } else {
      ("", 0)
    }
    let parts = @smpp.build_submit_sm_parts(
      @smpp.Address::alphanumeric(src),
      @smpp.Address::international(dst),
      msg,
      1U,
      0x2A,
      mode~,
    )
    let combined_hex = encode_trace_hex(parts)
    let coding_name = match coding {
      @smpp.SmscDefault => "GSM-7 (SMSC Default 0x00)"
      @smpp.Ucs2 => "UCS-2 (UTF-16BE 0x08)"
      _ => "0x\{@smpp.bytes_to_hex(Bytes::from_array([coding.to_byte()]))}"
    }
    let sb = StringBuilder()
    sb.write_string("{\"source\":")
    json_escape(sb, src)
    sb.write_string(",\"dest\":")
    json_escape(sb, dst)
    sb.write_string(",\"data_coding\":")
    json_escape(sb, coding_name)
    sb.write_string(",\"data_coding_byte\":\{coding.to_byte().to_int()}")
    sb.write_string(",\"can_gsm7\":\{can_gsm7},\"septets\":\{septets}")
    sb.write_string(
      ",\"packed_gsm7_bytes\":\{packed_bytes},\"packed_gsm7_hex\":",
    )
    json_escape(sb, packed_hex)
    sb.write_string(",\"mode\":")
    json_escape(sb, mode_label)
    sb.write_string(",\"segment_count\":\{parts.length()},\"combined_hex\":")
    json_escape(sb, combined_hex)
    sb.write_string(",\"segments\":[")
    for i in 0..<parts.length() {
      if i > 0 {
        sb.write_char(',')
      }
      let wire = @smpp.encode_pdu(parts[i])
      let dis = @smpp.dissect_pdu(wire)
      sb.write_string(
        "{\"index\":\{i + 1},\"total\":\{parts.length()},\"wire_bytes\":\{wire.length()},\"payload_bytes\":\{parts[i].effective_payload().length()},\"wire_hex\":",
      )
      json_escape(sb, @smpp.bytes_to_hex(wire))
      sb.write_string(",\"dissected\":")
      sb.write_string(dis.to_json_string())
      sb.write_char('}')
    }
    sb.write_string("]}")
    set_ok_json(sb.to_string())
  } catch {
    err => set_err_msg(Debug::to_repr(err).to_string())
  }
}

///|
#export_name("smpp_parse_dlr")
pub fn smpp_parse_dlr() -> Int32 {
  let raw = input_buf.to_string()
  try {
    let dlr = @smpp.parse_dlr(raw)
    set_ok_json(dlr.to_json_string())
  } catch {
    err => set_err_msg(Debug::to_repr(err).to_string())
  }
}

///|
#export_name("smpp_parse_time")
pub fn smpp_parse_time() -> Int32 {
  let raw = input_buf.to_string()
  try {
    let t = @smpp.parse_smpp_time(raw)
    let kind = match t {
      @smpp.Immediate => "Immediate"
      @smpp.Absolute(..) => "Absolute"
      @smpp.Relative(..) => "Relative"
    }
    let sb = StringBuilder()
    sb.write_string("{\"kind\":")
    json_escape(sb, kind)
    sb.write_string(",\"wire\":")
    json_escape(sb, t.format_wire())
    sb.write_string(",\"iso\":")
    json_escape(sb, t.format_iso())
    sb.write_string(",\"relative_seconds\":")
    match t.relative_seconds() {
      Some(secs) => sb.write_string("\{secs}")
      None => sb.write_string("null")
    }
    sb.write_char('}')
    set_ok_json(sb.to_string())
  } catch {
    err => set_err_msg(Debug::to_repr(err).to_string())
  }
}

///|
#export_name("smpp_pack_gsm7")
pub fn smpp_pack_gsm7() -> Int32 {
  let raw = input_buf.to_string()
  try {
    let (packed, septets) = @smpp.encode_gsm7_packed(raw)
    let unpacked = @smpp.decode_gsm7_packed(packed, septets)
    let sb = StringBuilder()
    sb.write_string(
      "{\"septets\":\{septets},\"packed_bytes\":\{packed.length()},\"packed_hex\":",
    )
    json_escape(sb, @smpp.bytes_to_hex(packed))
    sb.write_string(",\"roundtrip\":")
    json_escape(sb, unpacked)
    sb.write_char('}')
    set_ok_json(sb.to_string())
  } catch {
    err => set_err_msg(Debug::to_repr(err).to_string())
  }
}

///|
#export_name("smpp_get_json_len")
pub fn smpp_get_json_len() -> Int32 {
  last_json.val.length()
}

///|
#export_name("smpp_get_json_byte")
pub fn smpp_get_json_byte(idx : Int32) -> Int32 {
  if idx < 0 || idx >= last_json.val.length() {
    -1
  } else {
    last_json.val[idx].to_int()
  }
}

///|
#export_name("smpp_get_error_len")
pub fn smpp_get_error_len() -> Int32 {
  last_error.val.length()
}

///|
#export_name("smpp_get_error_byte")
pub fn smpp_get_error_byte(idx : Int32) -> Int32 {
  if idx < 0 || idx >= last_error.val.length() {
    -1
  } else {
    last_error.val[idx].to_int()
  }
}
