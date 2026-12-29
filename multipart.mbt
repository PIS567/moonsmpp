///|
/// User Data Header (UDH) concatenation reference metadata (8-bit IEI 0x00 or 16-bit IEI 0x08).
#derive(Eq, Debug)
pub(all) struct ConcatInfo {
  ref_num : UInt16
  total_parts : Int32
  part_num : Int32
  is_16bit_ref : Bool
}

///|
/// Single Information Element (IE) inside a 3GPP TS 23.040 User Data Header.
#derive(Eq, Debug)
pub(all) struct UdhElement {
  iei : Byte
  data : Bytes
}

///|
/// Parsed User Data Header plus the remaining user-data payload bytes.
#derive(Eq, Debug)
pub(all) struct ParsedUdh {
  udhl : Int32
  elements : Array[UdhElement]
  concat : ConcatInfo?
  payload : Bytes
}

///|
/// Parses a 3GPP User Data Header prefix from `data` (used when `esm_has_udhi(esm_class)` is true).
pub fn parse_udh(data : Bytes) -> ParsedUdh raise SmppError {
  if data.length() == 0 {
    raise TruncatedFrame(offset=0, needed=1, available=0)
  }
  let udhl = data[0].to_int()
  if 1 + udhl > data.length() {
    raise TruncatedFrame(offset=1, needed=udhl, available=data.length() - 1)
  }
  let elements : Array[UdhElement] = []
  let mut concat : ConcatInfo? = None
  let mut pos = 1
  let header_end = 1 + udhl
  while pos < header_end {
    if pos + 2 > header_end {
      raise TruncatedFrame(offset=pos, needed=2, available=header_end - pos)
    }
    let iei = data[pos]
    let iedl = data[pos + 1].to_int()
    pos += 2
    if pos + iedl > header_end {
      raise TruncatedFrame(offset=pos, needed=iedl, available=header_end - pos)
    }
    let ie_data = Bytes::makei(iedl, i => data[pos + i])
    elements.push({ iei, data: ie_data, })
    if iei == b'\x00' && iedl == 3 {
      let ref_num = ie_data[0].to_int().to_uint16()
      let total_parts = ie_data[1].to_int()
      let part_num = ie_data[2].to_int()
      concat = Some({ ref_num, total_parts, part_num, is_16bit_ref: false, })
    } else if iei == b'\x08' && iedl == 4 {
      let ref_num = ((ie_data[0].to_int() << 8) | ie_data[1].to_int()).to_uint16()
      let total_parts = ie_data[2].to_int()
      let part_num = ie_data[3].to_int()
      concat = Some({ ref_num, total_parts, part_num, is_16bit_ref: true, })
    }
    pos += iedl
  }
  let payload = Bytes::makei(data.length() - header_end, i => {
    data[header_end + i]
  })
  { udhl, elements, concat, payload, }
}

///|
/// Encodes a 6-byte (8-bit ref, IEI=0x00) or 7-byte (16-bit ref, IEI=0x08) concatenation UDH.
pub fn encode_concat_udh(info : ConcatInfo) -> Bytes raise SmppError {
  if info.total_parts < 1 || info.total_parts > 255 {
    raise InvalidFieldValue(field="total_parts", reason="must be in 1..=255")
  }
  if info.part_num < 1 || info.part_num > info.total_parts {
    raise InvalidFieldValue(
      field="part_num",
      reason="must be in 1..=total_parts",
    )
  }
  if info.is_16bit_ref {
    let hi = ((info.ref_num.to_int() >> 8) & 0xFF).to_byte()
    let lo = (info.ref_num.to_int() & 0xFF).to_byte()
    Bytes::from_array([
      b'\x06',
      b'\x08',
      b'\x04',
      hi,
      lo,
      info.total_parts.to_byte(),
      info.part_num.to_byte(),
    ])
  } else {
    Bytes::from_array([
      b'\x05',
      b'\x00',
      b'\x03',
      (info.ref_num.to_int() & 0xFF).to_byte(),
      info.total_parts.to_byte(),
      info.part_num.to_byte(),
    ])
  }
}

///|
/// Segmentation strategy for long SMS messages.
#derive(Eq, Debug)
pub(all) enum SplitMode {
  Udh8Bit
  Udh16Bit
  SarTlv
}

///|
/// Splits `text` into valid SMS segments (respecting GSM-7 extension-pair boundaries
/// and UTF-16 surrogate pairs so no character is ever split across segments).
pub fn split_text_segments(
  text : String,
  coding : DataCoding,
  mode~ : SplitMode = Udh8Bit,
) -> Array[Bytes] raise SmppError {
  match coding {
    SmscDefault | Ia5Ascii => {
      let single_max = 160
      let part_max = match mode {
        Udh8Bit => 153
        Udh16Bit => 152
        SarTlv => 160
      }
      let full = encode_gsm7_unpacked(text)
      if full.length() <= single_max {
        return [full]
      }
      // Split on character boundaries so 0x1B + ext is never torn across two parts.
      let parts : Array[Bytes] = []
      let mut cur = Buffer(capacity=part_max)
      for ch in text {
        let piece = encode_gsm7_unpacked(ch.to_string())
        if cur.length() + piece.length() > part_max && cur.length() > 0 {
          parts.push(cur.to_bytes())
          cur = Buffer(capacity=part_max)
        }
        cur.write_bytesview(piece[:])
      }
      if cur.length() > 0 {
        parts.push(cur.to_bytes())
      }
      parts
    }
    Ucs2 => {
      let single_max = 140
      let part_max = match mode {
        Udh8Bit => 134
        Udh16Bit => 132
        SarTlv => 140
      }
      let full = encode_ucs2(text)
      if full.length() <= single_max {
        return [full]
      }
      let parts : Array[Bytes] = []
      let mut cur = Buffer(capacity=part_max)
      for ch in text {
        let piece = encode_ucs2(ch.to_string())
        if cur.length() + piece.length() > part_max && cur.length() > 0 {
          parts.push(cur.to_bytes())
          cur = Buffer(capacity=part_max)
        }
        cur.write_bytesview(piece[:])
      }
      if cur.length() > 0 {
        parts.push(cur.to_bytes())
      }
      parts
    }
    Latin1 => {
      let single_max = 140
      let part_max = match mode {
        Udh8Bit => 134
        Udh16Bit => 133
        SarTlv => 140
      }
      let full = encode_latin1(text)
      if full.length() <= single_max {
        return [full]
      }
      let parts : Array[Bytes] = []
      let mut pos = 0
      while pos < full.length() {
        let take = if pos + part_max <= full.length() {
          part_max
        } else {
          full.length() - pos
        }
        parts.push(Bytes::makei(take, i => full[pos + i]))
        pos += take
      }
      parts
    }
    _ =>
      raise InvalidEncoding(
        encoding="DataCoding",
        reason="split_text_segments supports SmscDefault, Ia5Ascii, Latin1, and Ucs2",
      )
  }
}

///|
/// Builds one or more ready-to-send `submit_sm` PDUs for `text`, automatically
/// selecting GSM-7 or UCS-2 (when `data_coding` is omitted) and adding UDH or SAR TLVs
/// whenever the message exceeds a single SMS segment.
pub fn build_submit_sm_parts(
  source_addr : Address,
  dest_addr : Address,
  text : String,
  start_sequence : UInt32,
  ref_num : UInt16,
  data_coding~ : DataCoding? = None,
  mode~ : SplitMode = Udh8Bit,
  registered_delivery~ : Byte = b'\x01',
  service_type~ : String = "",
) -> Array[Pdu] raise SmppError {
  let coding = match data_coding {
    Some(c) => c
    None => choose_data_coding(text)
  }
  let segments = split_text_segments(text, coding, mode~)
  let total = segments.length()
  if total > 255 {
    raise FieldTooLong(field="multipart_segments", length=total, max=255)
  }
  let pdus : Array[Pdu] = []
  for i in 0..<total {
    let seq = if start_sequence == 0U {
      0U
    } else {
      start_sequence + i.reinterpret_as_uint()
    }
    if total == 1 {
      let sm = ShortMessagePdu::new(
        source_addr,
        dest_addr,
        segments[0],
        service_type~,
        registered_delivery~,
        data_coding=coding,
      )
      pdus.push(Pdu::new(SubmitSm, seq, SubmitSm(sm)))
    } else {
      match mode {
        Udh8Bit | Udh16Bit => {
          let udh = encode_concat_udh({
            ref_num,
            total_parts: total,
            part_num: i + 1,
            is_16bit_ref: mode == Udh16Bit,
          })
          let payload = udh + segments[i]
          let sm = ShortMessagePdu::new(
            source_addr,
            dest_addr,
            payload,
            service_type~,
            esm_class=ESM_FEATURE_UDHI,
            registered_delivery~,
            data_coding=coding,
          )
          pdus.push(Pdu::new(SubmitSm, seq, SubmitSm(sm)))
        }
        SarTlv => {
          let sm = ShortMessagePdu::new(
            source_addr,
            dest_addr,
            segments[i],
            service_type~,
            registered_delivery~,
            data_coding=coding,
          )
          pdus.push(
            Pdu::new(SubmitSm, seq, SubmitSm(sm), tlvs=[
              Tlv::sar_msg_ref_num(ref_num),
              Tlv::sar_total_segments(total.to_byte()),
              Tlv::sar_segment_seqnum((i + 1).to_byte()),
            ]),
          )
        }
      }
    }
  }
  pdus
}

///|
/// Reassembled single or multipart message emitted by `MultipartReassembler`.
#derive(Eq, Debug)
pub(all) struct ReassembledMessage {
  source_addr : Address
  dest_addr : Address
  data_coding : DataCoding
  ref_num : UInt16?
  total_parts : Int32
  payload : Bytes
}

///|
/// Decodes the reassembled message payload as text using its `data_coding`.
pub fn ReassembledMessage::decode_text(
  self : ReassembledMessage,
) -> String raise SmppError {
  decode_text(self.payload, self.data_coding)
}

///|
/// Internal state of an in-progress multipart message group.
pub struct PendingGroup {
  source_addr : Address
  dest_addr : Address
  data_coding : DataCoding
  ref_num : UInt16
  total_parts : Int32
  parts : Map[Int32, Bytes]
}

///|
/// Out-of-order multipart SMS reassembler supporting BOTH 8-bit/16-bit UDH
/// and SMPP SAR TLV (`0x020C`/`0x020E`/`0x020F`) segmentation.
pub struct MultipartReassembler {
  groups : Map[String, PendingGroup]
}

///|
pub fn MultipartReassembler::new() -> MultipartReassembler {
  { groups: {}, }
}

///|
/// Number of incomplete multipart message groups currently buffered.
pub fn MultipartReassembler::pending_count(
  self : MultipartReassembler,
) -> Int32 {
  self.groups.length()
}

///|
fn extract_sar_concat(tlvs : Array[Tlv]) -> ConcatInfo? {
  match
    (
      find_tlv(tlvs, TAG_SAR_MSG_REF_NUM),
      find_tlv(tlvs, TAG_SAR_TOTAL_SEGMENTS),
      find_tlv(tlvs, TAG_SAR_SEGMENT_SEQNUM),
    ) {
    (Some(r), Some(t), Some(s)) =>
      match (r.as_u16(), t.as_u8(), s.as_u8()) {
        (Some(ref_num), Some(tot), Some(seq)) =>
          Some({
            ref_num,
            total_parts: tot.to_int(),
            part_num: seq.to_int(),
            is_16bit_ref: true,
          })
        _ => None
      }
    _ => None
  }
}

///|
/// Feeds a `submit_sm` or `deliver_sm` PDU into the reassembler.
///
/// Single-part messages are returned immediately; multipart segments are buffered
/// until all `1..=total_parts` segments arrive (in any order), then concatenated
/// and returned while freeing the group entry.
pub fn MultipartReassembler::feed(
  self : MultipartReassembler,
  pdu : Pdu,
) -> ReassembledMessage? raise SmppError {
  let sm = match pdu.body {
    SubmitSm(s) | DeliverSm(s) => s
    _ =>
      raise InvalidFieldValue(
        field="command_id",
        reason="MultipartReassembler only accepts submit_sm or deliver_sm PDUs",
      )
  }
  let raw_payload = pdu.effective_payload()
  let mut concat : ConcatInfo? = None
  let mut clean_payload = raw_payload
  if esm_has_udhi(sm.esm_class) {
    let udh = parse_udh(raw_payload)
    concat = udh.concat
    clean_payload = udh.payload
  }
  if concat is None {
    concat = extract_sar_concat(pdu.tlvs)
  }
  match concat {
    None =>
      Some({
        source_addr: sm.source_addr,
        dest_addr: sm.dest_addr,
        data_coding: sm.data_coding,
        ref_num: None,
        total_parts: 1,
        payload: clean_payload,
      })
    Some(info) => {
      if info.total_parts < 1 ||
        info.part_num < 1 ||
        info.part_num > info.total_parts {
        raise InvalidFieldValue(
          field="concat",
          reason="invalid part_num \{info.part_num} / total_parts \{info.total_parts}",
        )
      }
      if info.total_parts == 1 {
        return Some({
          source_addr: sm.source_addr,
          dest_addr: sm.dest_addr,
          data_coding: sm.data_coding,
          ref_num: Some(info.ref_num),
          total_parts: 1,
          payload: clean_payload,
        })
      }
      let key = "\{sm.source_addr.addr}|\{sm.dest_addr.addr}|\{info.ref_num.to_int()}|\{info.total_parts}"
      let grp = match self.groups.get(key) {
        Some(existing) => existing
        None => {
          let created : PendingGroup = {
            source_addr: sm.source_addr,
            dest_addr: sm.dest_addr,
            data_coding: sm.data_coding,
            ref_num: info.ref_num,
            total_parts: info.total_parts,
            parts: {},
          }
          self.groups[key] = created
          created
        }
      }
      grp.parts[info.part_num] = clean_payload
      if grp.parts.length() < grp.total_parts {
        return None
      }
      let buf = Buffer(capacity=grp.total_parts * 140)
      for p in 1..<=grp.total_parts {
        match grp.parts.get(p) {
          Some(seg) => buf.write_bytesview(seg[:])
          None => return None
        }
      }
      self.groups.remove(key)
      Some({
        source_addr: grp.source_addr,
        dest_addr: grp.dest_addr,
        data_coding: grp.data_coding,
        ref_num: Some(grp.ref_num),
        total_parts: grp.total_parts,
        payload: buf.to_bytes(),
      })
    }
  }
}
