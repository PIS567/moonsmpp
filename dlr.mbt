///|
/// SMPP v3.4 Appendix B / Section 5.2.28 message delivery states.
#derive(Eq, Debug)
pub(all) enum DlrState {
  Enroute
  Delivered
  Expired
  Deleted
  Undeliverable
  Accepted
  Unknown
  Rejected
  Other(String)
}

///|
pub fn DlrState::from_str(s : String) -> DlrState {
  match to_ascii_upper(s) {
    "ENROUTE" => Enroute
    "DELIVRD" => Delivered
    "EXPIRED" => Expired
    "DELETED" => Deleted
    "UNDELIV" => Undeliverable
    "ACCEPTD" => Accepted
    "UNKNOWN" => Unknown
    "REJECTD" => Rejected
    _ => Other(s)
  }
}

///|
pub fn DlrState::to_code(self : DlrState) -> String {
  match self {
    Enroute => "ENROUTE"
    Delivered => "DELIVRD"
    Expired => "EXPIRED"
    Deleted => "DELETED"
    Undeliverable => "UNDELIV"
    Accepted => "ACCEPTD"
    Unknown => "UNKNOWN"
    Rejected => "REJECTD"
    Other(s) => s
  }
}

///|
/// Converts SMPP TLV `message_state` (tag 0x0427) numeric code to `DlrState`.
pub fn DlrState::from_tlv_byte(b : Byte) -> DlrState {
  match b {
    b'\x01' => Enroute
    b'\x02' => Delivered
    b'\x03' => Expired
    b'\x04' => Deleted
    b'\x05' => Undeliverable
    b'\x06' => Accepted
    b'\x07' => Unknown
    b'\x08' => Rejected
    _ => Other("0x\{bytes_to_hex(Bytes::from_array([b]))}")
  }
}

///|
/// Structured SMPP Delivery Receipt (DLR) per SMPP v3.4 Appendix B.
#derive(Eq, Debug)
pub(all) struct DeliveryReceipt {
  id : String
  sub : String
  dlvrd : String
  submit_date : String
  done_date : String
  stat : DlrState
  err : String
  text : String
  tlv_message_id : String?
  tlv_message_state : DlrState?
}

///|
fn to_ascii_upper(s : String) -> String {
  let sb = StringBuilder()
  for ch in s {
    let cp = ch.to_int()
    if cp >= 97 && cp <= 122 {
      sb.write_char((cp - 32).unsafe_to_char())
    } else {
      sb.write_char(ch)
    }
  }
  sb.to_string()
}

///|
fn to_ascii_lower(s : String) -> String {
  let sb = StringBuilder()
  for ch in s {
    let cp = ch.to_int()
    if cp >= 65 && cp <= 90 {
      sb.write_char((cp + 32).unsafe_to_char())
    } else {
      sb.write_char(ch)
    }
  }
  sb.to_string()
}

///|
fn slice_chars(chars : Array[Char], start : Int32, end : Int32) -> String {
  let sb = StringBuilder()
  for i in start..<end {
    sb.write_char(chars[i])
  }
  sb.to_string()
}

///|
fn find_sub_ascii_ci(
  haystack_lower : Array[Char],
  needle_lower : Array[Char],
  from : Int32,
) -> Int32? {
  let hlen = haystack_lower.length()
  let nlen = needle_lower.length()
  if nlen == 0 {
    return Some(from)
  }
  if from + nlen > hlen {
    return None
  }
  for i in from..<=(hlen - nlen) {
    let mut ok = true
    for j in 0..<nlen {
      if haystack_lower[i + j] != needle_lower[j] {
        ok = false
        break
      }
    }
    if ok {
      return Some(i)
    }
  }
  None
}

///|
fn trim_spaces(s : String) -> String {
  let chars = s.to_array()
  let mut start = 0
  let mut end = chars.length()
  while start < end &&
        (
          chars[start] == ' ' ||
          chars[start] == '\t' ||
          chars[start] == '\r' ||
          chars[start] == '\n'
        ) {
    start += 1
  }
  while end > start &&
        (
          chars[end - 1] == ' ' ||
          chars[end - 1] == '\t' ||
          chars[end - 1] == '\r' ||
          chars[end - 1] == '\n'
        ) {
    end -= 1
  }
  slice_chars(chars, start, end)
}

///|
/// Parses a standard SMPP Delivery Receipt text body:
/// `id:XXXXXXXXXX sub:001 dlvrd:001 submit date:YYMMDDhhmm done date:YYMMDDhhmm stat:DELIVRD err:000 text:...`
///
/// Handles both 10-digit (`YYMMDDhhmm`) and 12-digit (`YYMMDDhhmmss`) dates,
/// case-insensitive field labels, and arbitrary spaces inside the trailing `text:` field.
pub fn parse_dlr(raw : String) -> DeliveryReceipt raise SmppError {
  let chars = raw.to_array()
  let lower = to_ascii_lower(raw).to_array()
  let keys : Array[String] = [
    "id:", "sub:", "dlvrd:", "submit date:", "done date:", "stat:", "err:", "text:",
  ]
  // Locate each key's start position and value start position.
  let positions : Array[(Int32, Int32, Int32)] = [] // (key_idx, key_start, val_start)
  for k_idx in 0..<keys.length() {
    let needle = keys[k_idx].to_array()
    let mut search_from = 0
    for ;; {
      match find_sub_ascii_ci(lower, needle, search_from) {
        None => break
        Some(pos) => {
          // Require key to begin at index 0 or immediately after whitespace.
          let boundary_ok = pos == 0 ||
            lower[pos - 1] == ' ' ||
            lower[pos - 1] == '\t' ||
            lower[pos - 1] == '\n' ||
            lower[pos - 1] == '\r'
          if boundary_ok {
            positions.push((k_idx, pos, pos + needle.length()))
            break
          }
          search_from = pos + 1
        }
      }
    }
  }
  // Sort found positions by key_start (insertion sort on <= 8 entries).
  for i in 1..<positions.length() {
    let cur = positions[i]
    let mut j = i - 1
    while j >= 0 && positions[j].1 > cur.1 {
      positions[j + 1] = positions[j]
      j -= 1
    }
    positions[j + 1] = cur
  }
  let mut id = ""
  let mut has_id = false
  let mut sub = ""
  let mut dlvrd = ""
  let mut submit_date = ""
  let mut done_date = ""
  let mut stat_str = ""
  let mut has_stat = false
  let mut err = ""
  let mut text = ""
  for i in 0..<positions.length() {
    let (k_idx, _, val_start) = positions[i]
    let val_end = if k_idx == 7 || i + 1 >= positions.length() {
      chars.length()
    } else {
      positions[i + 1].1
    }
    let val = if k_idx == 7 {
      slice_chars(chars, val_start, val_end)
    } else {
      trim_spaces(slice_chars(chars, val_start, val_end))
    }
    match k_idx {
      0 => {
        id = val
        has_id = true
      }
      1 => sub = val
      2 => dlvrd = val
      3 => submit_date = val
      4 => done_date = val
      5 => {
        stat_str = val
        has_stat = true
      }
      6 => err = val
      7 => text = val
      _ => ()
    }
  }
  if !has_id || id.length() == 0 {
    raise InvalidDlrFormat(reason="missing required 'id:' field in DLR")
  }
  if !has_stat || stat_str.length() == 0 {
    raise InvalidDlrFormat(reason="missing required 'stat:' field in DLR")
  }
  {
    id,
    sub,
    dlvrd,
    submit_date,
    done_date,
    stat: DlrState::from_str(stat_str),
    err,
    text,
    tlv_message_id: None,
    tlv_message_state: None,
  }
}

///|
/// Formats a `DeliveryReceipt` back into canonical SMPP v3.4 Appendix B string syntax.
pub fn DeliveryReceipt::format(self : DeliveryReceipt) -> String {
  "id:\{self.id} sub:\{self.sub} dlvrd:\{self.dlvrd} submit date:\{self.submit_date} done date:\{self.done_date} stat:\{self.stat.to_code()} err:\{self.err} text:\{self.text}"
}

///|
/// Extracts a `DeliveryReceipt` from a `deliver_sm` PDU, combining the body text
/// with optional `receipted_message_id` (`0x001E`) and `message_state` (`0x0427`) TLVs.
///
/// Returns `None` if `pdu` is not a `deliver_sm` or does not have the SMSC DLR `esm_class` bit set.
pub fn extract_dlr_from_deliver_sm(
  pdu : Pdu,
) -> DeliveryReceipt? raise SmppError {
  match pdu.body {
    DeliverSm(sm) => {
      if !esm_is_delivery_receipt(sm.esm_class) {
        return None
      }
      let payload = pdu.effective_payload()
      let raw = decode_text(payload, sm.data_coding)
      let parsed = parse_dlr(raw)
      let tlv_message_id = match find_tlv(pdu.tlvs, TAG_RECEIPTED_MESSAGE_ID) {
        Some(t) => Some(t.as_c_string())
        None => None
      }
      let tlv_message_state = match find_tlv(pdu.tlvs, TAG_MESSAGE_STATE) {
        Some(t) =>
          match t.as_u8() {
            Some(b) => Some(DlrState::from_tlv_byte(b))
            None => None
          }
        None => None
      }
      Some({ ..parsed, tlv_message_id, tlv_message_state, })
    }
    _ => None
  }
}
