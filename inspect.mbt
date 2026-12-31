///|
/// A single byte-accurate wire field span produced by `dissect_pdu`.
#derive(Eq, Debug)
pub(all) struct FieldSpan {
  offset : Int32
  length : Int32
  section : String
  name : String
  value : String
  hex : String
}

///|
/// Complete byte-level dissection of one SMPP PDU (header, mandatory body,
/// optional TLVs, optional decoded text/DLR, and TLV schema issues).
#derive(Eq, Debug)
pub(all) struct DissectedPdu {
  pdu : Pdu
  total_bytes : Int32
  wire_hex : String
  spans : Array[FieldSpan]
  decoded_text : String?
  dlr : DeliveryReceipt?
  tlv_issues : Array[TlvValidationIssue]
}

///|
fn slice_hex(data : Bytes, start : Int32, len : Int32) -> String {
  bytes_to_hex(Bytes::makei(len, i => data[start + i]))
}

///|
fn push_span(
  spans : Array[FieldSpan],
  data : Bytes,
  offset : Int32,
  length : Int32,
  section : String,
  name : String,
  value : String,
) -> Int32 {
  spans.push({
    offset,
    length,
    section,
    name,
    value,
    hex: slice_hex(data, offset, length),
  })
  offset + length
}

///|
fn push_c_string_span(
  spans : Array[FieldSpan],
  data : Bytes,
  offset : Int32,
  section : String,
  name : String,
  s : String,
) -> Int32 {
  let len = s.length() + 1
  push_span(spans, data, offset, len, section, name, "\"\{s}\"")
}

///|
fn push_address_spans(
  spans : Array[FieldSpan],
  data : Bytes,
  offset : Int32,
  prefix : String,
  addr : Address,
) -> Int32 {
  let mut pos = push_span(
    spans,
    data,
    offset,
    1,
    "body",
    "\{prefix}_ton",
    "\{addr.ton.to_byte().to_int()}",
  )
  pos = push_span(
    spans,
    data,
    pos,
    1,
    "body",
    "\{prefix}_npi",
    "\{addr.npi.to_byte().to_int()}",
  )
  push_c_string_span(spans, data, pos, "body", prefix, addr.addr)
}

///|
fn push_short_message_spans(
  spans : Array[FieldSpan],
  data : Bytes,
  start : Int32,
  sm : ShortMessagePdu,
) -> Int32 {
  let mut pos = push_c_string_span(
    spans,
    data,
    start,
    "body",
    "service_type",
    sm.service_type,
  )
  pos = push_address_spans(spans, data, pos, "source_addr", sm.source_addr)
  pos = push_address_spans(spans, data, pos, "destination_addr", sm.dest_addr)
  pos = push_span(
    spans,
    data,
    pos,
    1,
    "body",
    "esm_class",
    "0x\{slice_hex(data, pos, 1)}",
  )
  pos = push_span(
    spans,
    data,
    pos,
    1,
    "body",
    "protocol_id",
    "\{sm.protocol_id.to_int()}",
  )
  pos = push_span(
    spans,
    data,
    pos,
    1,
    "body",
    "priority_flag",
    "\{sm.priority_flag.to_int()}",
  )
  pos = push_c_string_span(
    spans,
    data,
    pos,
    "body",
    "schedule_delivery_time",
    sm.schedule_delivery_time,
  )
  pos = push_c_string_span(
    spans,
    data,
    pos,
    "body",
    "validity_period",
    sm.validity_period,
  )
  pos = push_span(
    spans,
    data,
    pos,
    1,
    "body",
    "registered_delivery",
    "0x\{slice_hex(data, pos, 1)}",
  )
  pos = push_span(
    spans,
    data,
    pos,
    1,
    "body",
    "replace_if_present_flag",
    "\{sm.replace_if_present_flag.to_int()}",
  )
  pos = push_span(
    spans,
    data,
    pos,
    1,
    "body",
    "data_coding",
    "0x\{slice_hex(data, pos, 1)}",
  )
  pos = push_span(
    spans,
    data,
    pos,
    1,
    "body",
    "sm_default_msg_id",
    "\{sm.sm_default_msg_id.to_int()}",
  )
  pos = push_span(
    spans,
    data,
    pos,
    1,
    "body",
    "sm_length",
    "\{sm.short_message.length()}",
  )
  if sm.short_message.length() > 0 {
    pos = push_span(
      spans,
      data,
      pos,
      sm.short_message.length(),
      "body",
      "short_message",
      "\{sm.short_message.length()} bytes",
    )
  }
  pos
}

///|
/// Decodes and dissects a single SMPP wire frame into exact contiguous `FieldSpan`s
/// covering every byte from offset `0` through `command_length - 1`.
pub fn dissect_pdu(
  data : Bytes,
  limits~ : DecodeLimits = DecodeLimits::default(),
) -> DissectedPdu raise SmppError {
  let pdu = decode_pdu_with_limits(data, limits)
  let total_bytes = data.length()
  let spans : Array[FieldSpan] = []
  let mut pos = push_span(
    spans,
    data,
    0,
    4,
    "header",
    "command_length",
    "\{total_bytes}",
  )
  pos = push_span(
    spans,
    data,
    pos,
    4,
    "header",
    "command_id",
    "\{pdu.command_id.name()} (0x\{u32_to_hex(pdu.command_id.to_u32())})",
  )
  pos = push_span(
    spans,
    data,
    pos,
    4,
    "header",
    "command_status",
    "\{pdu.command_status.name()} (0x\{u32_to_hex(pdu.command_status.to_u32())})",
  )
  pos = push_span(
    spans,
    data,
    pos,
    4,
    "header",
    "sequence_number",
    "\{pdu.sequence_number}",
  )

  if pos < total_bytes {
    match pdu.body {
      Empty => ()
      BindTransmitter(b) | BindReceiver(b) | BindTransceiver(b) => {
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "system_id",
          b.system_id,
        )
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "password",
          b.password,
        )
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "system_type",
          b.system_type,
        )
        pos = push_span(
          spans,
          data,
          pos,
          1,
          "body",
          "interface_version",
          "0x\{slice_hex(data, pos, 1)}",
        )
        pos = push_address_spans(spans, data, pos, "address_range", {
          ton: b.addr_ton,
          npi: b.addr_npi,
          addr: b.address_range,
        })
      }
      BindTransmitterResp(b) | BindReceiverResp(b) | BindTransceiverResp(b) =>
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "system_id",
          b.system_id,
        )
      Outbind(o) => {
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "system_id",
          o.system_id,
        )
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "password",
          o.password,
        )
      }
      SubmitSm(sm) | DeliverSm(sm) =>
        pos = push_short_message_spans(spans, data, pos, sm)
      SubmitSmResp(m)
      | DeliverSmResp(m)
      | DataSmResp(m)
      | BroadcastSmResp(m)
      | QueryBroadcastSmResp(m) =>
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "message_id",
          m.message_id,
        )
      SubmitMulti(sm) => {
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "service_type",
          sm.service_type,
        )
        pos = push_address_spans(
          spans,
          data,
          pos,
          "source_addr",
          sm.source_addr,
        )
        pos = push_span(
          spans,
          data,
          pos,
          1,
          "body",
          "number_of_dests",
          "\{sm.dest_addresses.length()}",
        )
        for i in 0..<sm.dest_addresses.length() {
          match sm.dest_addresses[i] {
            Sme(addr) => {
              pos = push_span(
                spans,
                data,
                pos,
                1,
                "body",
                "dest[\{i}].flag",
                "SME(1)",
              )
              pos = push_address_spans(spans, data, pos, "dest[\{i}]", addr)
            }
            DistributionList(dl) => {
              pos = push_span(
                spans,
                data,
                pos,
                1,
                "body",
                "dest[\{i}].flag",
                "DL(2)",
              )
              pos = push_c_string_span(
                spans,
                data,
                pos,
                "body",
                "dest[\{i}].dl",
                dl,
              )
            }
          }
        }
        pos = push_span(
          spans,
          data,
          pos,
          1,
          "body",
          "esm_class",
          "0x\{slice_hex(data, pos, 1)}",
        )
        pos = push_span(
          spans,
          data,
          pos,
          1,
          "body",
          "protocol_id",
          "\{sm.protocol_id.to_int()}",
        )
        pos = push_span(
          spans,
          data,
          pos,
          1,
          "body",
          "priority_flag",
          "\{sm.priority_flag.to_int()}",
        )
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "schedule_delivery_time",
          sm.schedule_delivery_time,
        )
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "validity_period",
          sm.validity_period,
        )
        pos = push_span(
          spans,
          data,
          pos,
          1,
          "body",
          "registered_delivery",
          "0x\{slice_hex(data, pos, 1)}",
        )
        pos = push_span(
          spans,
          data,
          pos,
          1,
          "body",
          "replace_if_present_flag",
          "\{sm.replace_if_present_flag.to_int()}",
        )
        pos = push_span(
          spans,
          data,
          pos,
          1,
          "body",
          "data_coding",
          "0x\{slice_hex(data, pos, 1)}",
        )
        pos = push_span(
          spans,
          data,
          pos,
          1,
          "body",
          "sm_default_msg_id",
          "\{sm.sm_default_msg_id.to_int()}",
        )
        pos = push_span(
          spans,
          data,
          pos,
          1,
          "body",
          "sm_length",
          "\{sm.short_message.length()}",
        )
        if sm.short_message.length() > 0 {
          pos = push_span(
            spans,
            data,
            pos,
            sm.short_message.length(),
            "body",
            "short_message",
            "\{sm.short_message.length()} bytes",
          )
        }
      }
      SubmitMultiResp(resp) => {
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "message_id",
          resp.message_id,
        )
        pos = push_span(
          spans,
          data,
          pos,
          1,
          "body",
          "no_unsuccess",
          "\{resp.unsuccess_smes.length()}",
        )
        for i in 0..<resp.unsuccess_smes.length() {
          let u = resp.unsuccess_smes[i]
          pos = push_address_spans(
            spans,
            data,
            pos,
            "unsuccess[\{i}]",
            u.dest_addr,
          )
          pos = push_span(
            spans,
            data,
            pos,
            4,
            "body",
            "unsuccess[\{i}].status",
            u.error_status_code.name(),
          )
        }
      }
      QuerySm(q) => {
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "message_id",
          q.message_id,
        )
        pos = push_address_spans(spans, data, pos, "source_addr", q.source_addr)
      }
      QueryBroadcastSm(q) => {
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "message_id",
          q.message_id,
        )
        pos = push_address_spans(spans, data, pos, "source_addr", q.source_addr)
      }
      QuerySmResp(q) => {
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "message_id",
          q.message_id,
        )
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "final_date",
          q.final_date,
        )
        pos = push_span(
          spans,
          data,
          pos,
          1,
          "body",
          "message_state",
          DlrState::from_tlv_byte(q.message_state).to_code(),
        )
        pos = push_span(
          spans,
          data,
          pos,
          1,
          "body",
          "error_code",
          "\{q.error_code.to_int()}",
        )
      }
      CancelSm(c) => {
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "service_type",
          c.service_type,
        )
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "message_id",
          c.message_id,
        )
        pos = push_address_spans(spans, data, pos, "source_addr", c.source_addr)
        pos = push_address_spans(
          spans,
          data,
          pos,
          "destination_addr",
          c.dest_addr,
        )
      }
      CancelBroadcastSm(c) => {
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "service_type",
          c.service_type,
        )
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "message_id",
          c.message_id,
        )
        pos = push_address_spans(spans, data, pos, "source_addr", c.source_addr)
      }
      ReplaceSm(rep) => {
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "message_id",
          rep.message_id,
        )
        pos = push_address_spans(
          spans,
          data,
          pos,
          "source_addr",
          rep.source_addr,
        )
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "schedule_delivery_time",
          rep.schedule_delivery_time,
        )
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "validity_period",
          rep.validity_period,
        )
        pos = push_span(
          spans,
          data,
          pos,
          1,
          "body",
          "registered_delivery",
          "0x\{slice_hex(data, pos, 1)}",
        )
        pos = push_span(
          spans,
          data,
          pos,
          1,
          "body",
          "sm_default_msg_id",
          "\{rep.sm_default_msg_id.to_int()}",
        )
        pos = push_span(
          spans,
          data,
          pos,
          1,
          "body",
          "sm_length",
          "\{rep.short_message.length()}",
        )
        if rep.short_message.length() > 0 {
          pos = push_span(
            spans,
            data,
            pos,
            rep.short_message.length(),
            "body",
            "short_message",
            "\{rep.short_message.length()} bytes",
          )
        }
      }
      DataSm(d) => {
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "service_type",
          d.service_type,
        )
        pos = push_address_spans(spans, data, pos, "source_addr", d.source_addr)
        pos = push_address_spans(
          spans,
          data,
          pos,
          "destination_addr",
          d.dest_addr,
        )
        pos = push_span(
          spans,
          data,
          pos,
          1,
          "body",
          "esm_class",
          "0x\{slice_hex(data, pos, 1)}",
        )
        pos = push_span(
          spans,
          data,
          pos,
          1,
          "body",
          "registered_delivery",
          "0x\{slice_hex(data, pos, 1)}",
        )
        pos = push_span(
          spans,
          data,
          pos,
          1,
          "body",
          "data_coding",
          "0x\{slice_hex(data, pos, 1)}",
        )
      }
      AlertNotification(a) => {
        pos = push_address_spans(spans, data, pos, "source_addr", a.source_addr)
        pos = push_address_spans(spans, data, pos, "esme_addr", a.esme_addr)
      }
      BroadcastSm(b) => {
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "service_type",
          b.service_type,
        )
        pos = push_address_spans(spans, data, pos, "source_addr", b.source_addr)
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "message_id",
          b.message_id,
        )
        pos = push_span(
          spans,
          data,
          pos,
          1,
          "body",
          "priority_flag",
          "\{b.priority_flag.to_int()}",
        )
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "schedule_delivery_time",
          b.schedule_delivery_time,
        )
        pos = push_c_string_span(
          spans,
          data,
          pos,
          "body",
          "validity_period",
          b.validity_period,
        )
        pos = push_span(
          spans,
          data,
          pos,
          1,
          "body",
          "replace_if_present_flag",
          "\{b.replace_if_present_flag.to_int()}",
        )
        pos = push_span(
          spans,
          data,
          pos,
          1,
          "body",
          "data_coding",
          "0x\{slice_hex(data, pos, 1)}",
        )
        pos = push_span(
          spans,
          data,
          pos,
          1,
          "body",
          "sm_default_msg_id",
          "\{b.sm_default_msg_id.to_int()}",
        )
      }
      Raw(raw) =>
        if raw.length() > 0 {
          pos = push_span(
            spans,
            data,
            pos,
            raw.length(),
            "body",
            "raw_payload",
            "\{raw.length()} bytes",
          )
        }
    }
    for t in pdu.tlvs {
      let tlen = 4 + t.value.length()
      pos = push_span(
        spans,
        data,
        pos,
        tlen,
        "tlv",
        "tlv.\{tlv_tag_name(t.tag)} (0x\{u16_to_hex(t.tag)})",
        decode_tlv_human(t),
      )
    }
  }

  let tlv_issues : Array[TlvValidationIssue] = []
  for t in pdu.tlvs {
    if validate_tlv(t) is Some(issue) {
      tlv_issues.push(issue)
    }
  }

  let decoded_text : String? = match pdu.body {
    SubmitSm(sm) | DeliverSm(sm) => {
      let payload = pdu.effective_payload()
      let body_bytes = if esm_has_udhi(sm.esm_class) {
        try parse_udh(payload).payload catch {
          _ => payload
        } noraise {
          v => v
        }
      } else {
        payload
      }
      if body_bytes.length() == 0 {
        None
      } else {
        try Some(decode_text(body_bytes, sm.data_coding)) catch {
          _ => None
        } noraise {
          v => v
        }
      }
    }
    BroadcastSm(b) => {
      let payload = pdu.effective_payload()
      if payload.length() == 0 {
        None
      } else {
        try Some(decode_text(payload, b.data_coding)) catch {
          _ => None
        } noraise {
          v => v
        }
      }
    }
    DataSm(d) => {
      let payload = pdu.effective_payload()
      if payload.length() == 0 {
        None
      } else {
        try Some(decode_text(payload, d.data_coding)) catch {
          _ => None
        } noraise {
          v => v
        }
      }
    }
    _ => None
  }

  let dlr : DeliveryReceipt? = try extract_dlr_from_deliver_sm(pdu) catch {
    _ => None
  } noraise {
    v => v
  }

  {
    pdu,
    total_bytes,
    wire_hex: bytes_to_hex(data),
    spans,
    decoded_text,
    dlr,
    tlv_issues,
  }
}

///|
fn write_json_escaped(sb : StringBuilder, s : String) -> Unit {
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
          sb.write_char(nibble_to_hex(code >> 4))
          sb.write_char(nibble_to_hex(code))
        } else {
          sb.write_char(ch)
        }
      }
    }
  }
  sb.write_char('"')
}

///|
/// Serializes a `DeliveryReceipt` to deterministic JSON without external JSON crates.
pub fn DeliveryReceipt::to_json_string(self : DeliveryReceipt) -> String {
  let sb = StringBuilder()
  sb.write_string("{\"id\":")
  write_json_escaped(sb, self.id)
  sb.write_string(",\"sub\":")
  write_json_escaped(sb, self.sub)
  sb.write_string(",\"dlvrd\":")
  write_json_escaped(sb, self.dlvrd)
  sb.write_string(",\"submit_date\":")
  write_json_escaped(sb, self.submit_date)
  sb.write_string(",\"done_date\":")
  write_json_escaped(sb, self.done_date)
  sb.write_string(",\"stat\":")
  write_json_escaped(sb, self.stat.to_code())
  sb.write_string(",\"err\":")
  write_json_escaped(sb, self.err)
  sb.write_string(",\"text\":")
  write_json_escaped(sb, self.text)
  sb.write_string(",\"tlv_message_id\":")
  match self.tlv_message_id {
    Some(v) => write_json_escaped(sb, v)
    None => sb.write_string("null")
  }
  sb.write_string(",\"tlv_message_state\":")
  match self.tlv_message_state {
    Some(st) => write_json_escaped(sb, st.to_code())
    None => sb.write_string("null")
  }
  sb.write_char('}')
  sb.to_string()
}

///|
/// Serializes a `DissectedPdu` (header, byte spans, TLVs, decoded text, DLR, issues) to JSON.
pub fn DissectedPdu::to_json_string(self : DissectedPdu) -> String {
  let sb = StringBuilder()
  sb.write_string("{\"command_id\":")
  write_json_escaped(sb, self.pdu.command_id.name())
  sb.write_string(",\"command_id_hex\":")
  write_json_escaped(sb, "0x\{u32_to_hex(self.pdu.command_id.to_u32())}")
  sb.write_string(",\"command_status\":")
  write_json_escaped(sb, self.pdu.command_status.name())
  sb.write_string(",\"sequence_number\":\{self.pdu.sequence_number}")
  sb.write_string(",\"total_bytes\":\{self.total_bytes}")
  sb.write_string(",\"wire_hex\":")
  write_json_escaped(sb, self.wire_hex)
  sb.write_string(",\"decoded_text\":")
  match self.decoded_text {
    Some(t) => write_json_escaped(sb, t)
    None => sb.write_string("null")
  }
  sb.write_string(",\"dlr\":")
  match self.dlr {
    Some(d) => sb.write_string(d.to_json_string())
    None => sb.write_string("null")
  }
  sb.write_string(",\"spans\":[")
  for i in 0..<self.spans.length() {
    if i > 0 {
      sb.write_char(',')
    }
    let sp = self.spans[i]
    sb.write_string(
      "{\"offset\":\{sp.offset},\"length\":\{sp.length},\"section\":",
    )
    write_json_escaped(sb, sp.section)
    sb.write_string(",\"name\":")
    write_json_escaped(sb, sp.name)
    sb.write_string(",\"value\":")
    write_json_escaped(sb, sp.value)
    sb.write_string(",\"hex\":")
    write_json_escaped(sb, sp.hex)
    sb.write_char('}')
  }
  sb.write_string("],\"tlv_issues\":[")
  for i in 0..<self.tlv_issues.length() {
    if i > 0 {
      sb.write_char(',')
    }
    let iss = self.tlv_issues[i]
    sb.write_string("{\"tag\":")
    write_json_escaped(sb, "0x\{u16_to_hex(iss.tag)}")
    sb.write_string(",\"tag_name\":")
    write_json_escaped(sb, iss.tag_name)
    sb.write_string(",\"reason\":")
    write_json_escaped(sb, iss.reason)
    sb.write_char('}')
  }
  sb.write_string("]}")
  sb.to_string()
}

///|
/// Serializes an `AuditReport` to deterministic JSON.
pub fn AuditReport::to_json_string(self : AuditReport) -> String {
  let sb = StringBuilder()
  sb.write_string(
    "{\"total_pdus\":\{self.total_pdus},\"request_count\":\{self.request_count},\"response_count\":\{self.response_count},\"error_count\":\{self.error_count},\"warning_count\":\{self.warning_count},\"findings\":[",
  )
  for i in 0..<self.findings.length() {
    if i > 0 {
      sb.write_char(',')
    }
    let f = self.findings[i]
    sb.write_string(
      "{\"pdu_index\":\{f.pdu_index},\"sequence_number\":\{f.sequence_number},\"severity\":",
    )
    write_json_escaped(sb, f.severity.label())
    sb.write_string(",\"code\":")
    write_json_escaped(sb, f.code)
    sb.write_string(",\"message\":")
    write_json_escaped(sb, f.message)
    sb.write_char('}')
  }
  sb.write_string("]}")
  sb.to_string()
}

///|
/// Renders a human-readable byte-offset dissection table for terminal inspection.
pub fn DissectedPdu::format_table(self : DissectedPdu) -> String {
  let sb = StringBuilder()
  sb.write_string(
    "=== Dissect \{self.pdu.command_id.name()} (\{self.total_bytes}B, seq=\{self.pdu.sequence_number}, status=\{self.pdu.command_status.name()}) ===\n",
  )
  for sp in self.spans {
    sb.write_string(
      "  [\{sp.offset}..\{sp.offset + sp.length}) \{sp.length}B [\{sp.section}] \{sp.name} = \{sp.value}  (0x\{sp.hex})\n",
    )
  }
  if self.decoded_text is Some(txt) {
    sb.write_string("  Decoded text: \{txt}\n")
  }
  if self.dlr is Some(d) {
    sb.write_string("  DLR: id=\{d.id} stat=\{d.stat.to_code()} err=\{d.err}\n")
  }
  for iss in self.tlv_issues {
    sb.write_string("  [TLV-ISSUE] \{iss.tag_name}: \{iss.reason}\n")
  }
  sb.to_string()
}
