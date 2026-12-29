///|
/// Standard SMPP v3.4 / v5.0 Optional Parameter (TLV) tag constants.
pub const TAG_DEST_ADDR_SUBUNIT : UInt16 = 0x0005

///|
pub const TAG_DEST_NETWORK_TYPE : UInt16 = 0x0006

///|
pub const TAG_DEST_BEARER_TYPE : UInt16 = 0x0007

///|
pub const TAG_DEST_TELEMATICS_ID : UInt16 = 0x0008

///|
pub const TAG_SOURCE_ADDR_SUBUNIT : UInt16 = 0x000D

///|
pub const TAG_SOURCE_NETWORK_TYPE : UInt16 = 0x000E

///|
pub const TAG_SOURCE_BEARER_TYPE : UInt16 = 0x000F

///|
pub const TAG_SOURCE_TELEMATICS_ID : UInt16 = 0x0010

///|
pub const TAG_QOS_TIME_TO_LIVE : UInt16 = 0x0017

///|
pub const TAG_PAYLOAD_TYPE : UInt16 = 0x0019

///|
pub const TAG_ADDITIONAL_STATUS_INFO_TEXT : UInt16 = 0x001D

///|
pub const TAG_RECEIPTED_MESSAGE_ID : UInt16 = 0x001E

///|
pub const TAG_MS_MSG_WAIT_FACILITIES : UInt16 = 0x0030

///|
pub const TAG_PRIVACY_INDICATOR : UInt16 = 0x0201

///|
pub const TAG_SOURCE_SUBADDRESS : UInt16 = 0x0202

///|
pub const TAG_DEST_SUBADDRESS : UInt16 = 0x0203

///|
pub const TAG_USER_MESSAGE_REFERENCE : UInt16 = 0x0204

///|
pub const TAG_USER_RESPONSE_CODE : UInt16 = 0x0205

///|
pub const TAG_SOURCE_PORT : UInt16 = 0x020A

///|
pub const TAG_DESTINATION_PORT : UInt16 = 0x020B

///|
pub const TAG_SAR_MSG_REF_NUM : UInt16 = 0x020C

///|
pub const TAG_LANGUAGE_INDICATOR : UInt16 = 0x020D

///|
pub const TAG_SAR_TOTAL_SEGMENTS : UInt16 = 0x020E

///|
pub const TAG_SAR_SEGMENT_SEQNUM : UInt16 = 0x020F

///|
pub const TAG_SC_INTERFACE_VERSION : UInt16 = 0x0210

///|
pub const TAG_CALLBACK_NUM_PRES_IND : UInt16 = 0x0302

///|
pub const TAG_CALLBACK_NUM_ATAG : UInt16 = 0x0303

///|
pub const TAG_NUMBER_OF_MESSAGES : UInt16 = 0x0304

///|
pub const TAG_CALLBACK_NUM : UInt16 = 0x0381

///|
pub const TAG_DPF_RESULT : UInt16 = 0x0420

///|
pub const TAG_SET_DPF : UInt16 = 0x0421

///|
pub const TAG_MS_AVAILABILITY_STATUS : UInt16 = 0x0422

///|
pub const TAG_NETWORK_ERROR_CODE : UInt16 = 0x0423

///|
pub const TAG_MESSAGE_PAYLOAD : UInt16 = 0x0424

///|
pub const TAG_DELIVERY_FAILURE_REASON : UInt16 = 0x0425

///|
pub const TAG_MORE_MESSAGES_TO_SEND : UInt16 = 0x0426

///|
pub const TAG_MESSAGE_STATE : UInt16 = 0x0427

///|
pub const TAG_CONGESTION_STATE : UInt16 = 0x0428

///|
pub const TAG_USSD_SERVICE_OP : UInt16 = 0x0501

///|
pub const TAG_BILLING_IDENTIFICATION : UInt16 = 0x060B

///|
pub const TAG_DEST_NETWORK_ID : UInt16 = 0x060E

///|
pub const TAG_SOURCE_NETWORK_ID : UInt16 = 0x060D

///|
pub const TAG_ITS_REPLY_TYPE : UInt16 = 0x1380

///|
pub const TAG_ITS_SESSION_INFO : UInt16 = 0x1383

///|
/// An SMPP Optional Parameter (Tag-Length-Value).
#derive(Eq, Debug)
pub(all) struct Tlv {
  tag : UInt16
  value : Bytes
}

///|
pub fn Tlv::new(tag : UInt16, value : Bytes) -> Tlv {
  { tag, value, }
}

///|
pub fn Tlv::uint8(tag : UInt16, v : Byte) -> Tlv {
  { tag, value: Bytes::from_array([v]), }
}

///|
pub fn Tlv::uint16(tag : UInt16, v : UInt16) -> Tlv {
  let hi = ((v.to_int() >> 8) & 0xFF).to_byte()
  let lo = (v.to_int() & 0xFF).to_byte()
  { tag, value: Bytes::from_array([hi, lo]), }
}

///|
pub fn Tlv::uint32(tag : UInt16, v : UInt32) -> Tlv {
  let buf = Buffer(capacity=4)
  buf.write_uint_be(v)
  { tag, value: buf.to_bytes(), }
}

///|
/// Constructs a NUL-terminated C-Octet string TLV.
pub fn Tlv::c_string(tag : UInt16, s : String) -> Tlv {
  let buf = Buffer(capacity=s.length() + 1)
  buf.write_string_utf8(s)
  buf.write_byte(b'\x00')
  { tag, value: buf.to_bytes(), }
}

///|
/// Convenience builders for frequently used SMPP TLVs.
pub fn Tlv::sar_msg_ref_num(ref_num : UInt16) -> Tlv {
  Tlv::uint16(TAG_SAR_MSG_REF_NUM, ref_num)
}

///|
pub fn Tlv::sar_total_segments(total : Byte) -> Tlv {
  Tlv::uint8(TAG_SAR_TOTAL_SEGMENTS, total)
}

///|
pub fn Tlv::sar_segment_seqnum(seq : Byte) -> Tlv {
  Tlv::uint8(TAG_SAR_SEGMENT_SEQNUM, seq)
}

///|
pub fn Tlv::message_payload(payload : Bytes) -> Tlv {
  Tlv::new(TAG_MESSAGE_PAYLOAD, payload)
}

///|
pub fn Tlv::receipted_message_id(msg_id : String) -> Tlv {
  Tlv::c_string(TAG_RECEIPTED_MESSAGE_ID, msg_id)
}

///|
pub fn Tlv::message_state(state : Byte) -> Tlv {
  Tlv::uint8(TAG_MESSAGE_STATE, state)
}

///|
pub fn Tlv::sc_interface_version(ver : Byte) -> Tlv {
  Tlv::uint8(TAG_SC_INTERFACE_VERSION, ver)
}

///|
pub fn Tlv::user_message_reference(ref_num : UInt16) -> Tlv {
  Tlv::uint16(TAG_USER_MESSAGE_REFERENCE, ref_num)
}

///|
pub fn Tlv::network_error_code(net_type : Byte, code : UInt16) -> Tlv {
  let hi = ((code.to_int() >> 8) & 0xFF).to_byte()
  let lo = (code.to_int() & 0xFF).to_byte()
  { tag: TAG_NETWORK_ERROR_CODE, value: Bytes::from_array([net_type, hi, lo]), }
}

///|
pub fn Tlv::as_u8(self : Tlv) -> Byte? {
  if self.value.length() == 1 {
    Some(self.value[0])
  } else {
    None
  }
}

///|
pub fn Tlv::as_u16(self : Tlv) -> UInt16? {
  if self.value.length() == 2 {
    let hi = self.value[0].to_int()
    let lo = self.value[1].to_int()
    Some(((hi << 8) | lo).to_uint16())
  } else {
    None
  }
}

///|
pub fn Tlv::as_u32(self : Tlv) -> UInt32? {
  if self.value.length() == 4 {
    let b0 = self.value[0].to_uint()
    let b1 = self.value[1].to_uint()
    let b2 = self.value[2].to_uint()
    let b3 = self.value[3].to_uint()
    Some((b0 << 24) | (b1 << 16) | (b2 << 8) | b3)
  } else {
    None
  }
}

///|
/// Decodes an ASCII/UTF-8 C-Octet string TLV, stripping a single trailing NUL if present.
pub fn Tlv::as_c_string(self : Tlv) -> String {
  let len = self.value.length()
  let end = if len > 0 && self.value[len - 1] == b'\x00' {
    len - 1
  } else {
    len
  }
  ascii_bytes_to_string(self.value, 0, end)
}

///|
/// Returns true if the TLV tag falls in the SMPP vendor-specific range (`0x1400..=0x3FFF`).
pub fn Tlv::is_vendor_specific(self : Tlv) -> Bool {
  self.tag >= 0x1400 && self.tag <= 0x3FFF
}

///|
/// Human-readable canonical SMPP tag name.
pub fn tlv_tag_name(tag : UInt16) -> String {
  match tag {
    0x0005 => "dest_addr_subunit"
    0x0006 => "dest_network_type"
    0x0007 => "dest_bearer_type"
    0x0008 => "dest_telematics_id"
    0x000D => "source_addr_subunit"
    0x000E => "source_network_type"
    0x000F => "source_bearer_type"
    0x0010 => "source_telematics_id"
    0x0017 => "qos_time_to_live"
    0x0019 => "payload_type"
    0x001D => "additional_status_info_text"
    0x001E => "receipted_message_id"
    0x0030 => "ms_msg_wait_facilities"
    0x0201 => "privacy_indicator"
    0x0202 => "source_subaddress"
    0x0203 => "dest_subaddress"
    0x0204 => "user_message_reference"
    0x0205 => "user_response_code"
    0x020A => "source_port"
    0x020B => "destination_port"
    0x020C => "sar_msg_ref_num"
    0x020D => "language_indicator"
    0x020E => "sar_total_segments"
    0x020F => "sar_segment_seqnum"
    0x0210 => "sc_interface_version"
    0x0302 => "callback_num_pres_ind"
    0x0303 => "callback_num_atag"
    0x0304 => "number_of_messages"
    0x0381 => "callback_num"
    0x0420 => "dpf_result"
    0x0421 => "set_dpf"
    0x0422 => "ms_availability_status"
    0x0423 => "network_error_code"
    0x0424 => "message_payload"
    0x0425 => "delivery_failure_reason"
    0x0426 => "more_messages_to_send"
    0x0427 => "message_state"
    0x0428 => "congestion_state"
    0x0501 => "ussd_service_op"
    0x060B => "billing_identification"
    0x060D => "source_network_id"
    0x060E => "dest_network_id"
    0x1380 => "its_reply_type"
    0x1383 => "its_session_info"
    _ =>
      if tag >= 0x1400 && tag <= 0x3FFF {
        "vendor(0x\{u16_to_hex(tag)})"
      } else {
        "unknown(0x\{u16_to_hex(tag)})"
      }
  }
}

///|
/// Finds the first TLV with the given tag in a TLV array.
pub fn find_tlv(tlvs : Array[Tlv], tag : UInt16) -> Tlv? {
  for t in tlvs {
    if t.tag == tag {
      return Some(t)
    }
  }
  None
}

///|
fn ascii_bytes_to_string(data : Bytes, start : Int32, end : Int32) -> String {
  let sb = StringBuilder()
  for i in start..<end {
    sb.write_char(data[i].to_int().unsafe_to_char())
  }
  sb.to_string()
}
