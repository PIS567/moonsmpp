///|
/// Additional SMPP v5.0 & Cell Broadcast Optional Parameter (TLV) tag constants.
pub const TAG_BROADCAST_CHANNEL_INDICATOR : UInt16 = 0x0600

///|
pub const TAG_BROADCAST_CONTENT_TYPE : UInt16 = 0x0601

///|
pub const TAG_BROADCAST_CONTENT_TYPE_INFO : UInt16 = 0x0602

///|
pub const TAG_BROADCAST_MESSAGE_CLASS : UInt16 = 0x0603

///|
pub const TAG_BROADCAST_ERROR_STATUS : UInt16 = 0x0604

///|
pub const TAG_BROADCAST_FREQUENCY_INTERVAL : UInt16 = 0x0605

///|
pub const TAG_BROADCAST_AREA_IDENTIFIER : UInt16 = 0x0606

///|
pub const TAG_BROADCAST_REP_NUM : UInt16 = 0x0607

///|
pub const TAG_BROADCAST_AREA_SUCCESS : UInt16 = 0x0608

///|
pub const TAG_BROADCAST_END_TIME : UInt16 = 0x0609

///|
pub const TAG_BROADCAST_SERVICE_GROUP : UInt16 = 0x060A

///|
pub const TAG_DEST_ADDR_NP_RESOLUTION : UInt16 = 0x0611

///|
pub const TAG_DEST_ADDR_NP_INFORMATION : UInt16 = 0x0612

///|
pub const TAG_DEST_ADDR_NP_COUNTRY : UInt16 = 0x0613

///|
pub const TAG_DISPLAY_TIME : UInt16 = 0x1201

///|
pub const TAG_SMS_SIGNAL : UInt16 = 0x1203

///|
pub const TAG_MS_VALIDITY : UInt16 = 0x1204

///|
pub const TAG_ALERT_ON_MESSAGE_DELIVERY : UInt16 = 0x130C

///|
/// Value-shape specification for an SMPP v3.4 / v5.0 TLV tag.
#derive(Eq, Debug)
pub(all) enum TlvValueKind {
  UInt8(min~ : Int32, max~ : Int32)
  UInt16
  UInt32
  COctet(min~ : Int32, max~ : Int32)
  Octet(min~ : Int32, max~ : Int32)
  NetworkErrorCode
  EmptyOrUInt8
}

///|
/// Schema metadata for a standard SMPP TLV tag.
#derive(Eq, Debug)
pub(all) struct TlvSpec {
  tag : UInt16
  name : String
  kind : TlvValueKind
  since_version : Byte
}

///|
/// Validation finding emitted by `validate_tlv`.
#derive(Eq, Debug)
pub(all) struct TlvValidationIssue {
  tag : UInt16
  tag_name : String
  reason : String
}

///|
/// Looks up the SMPP v3.4 / v5.0 schema specification for a standard TLV tag.
pub fn tlv_spec(tag : UInt16) -> TlvSpec? {
  match tag {
    0x0005 =>
      Some({
        tag,
        name: "dest_addr_subunit",
        kind: UInt8(min=0, max=4),
        since_version: INTERFACE_VERSION_34,
      })
    0x0006 =>
      Some({
        tag,
        name: "dest_network_type",
        kind: UInt8(min=0, max=8),
        since_version: INTERFACE_VERSION_34,
      })
    0x0007 =>
      Some({
        tag,
        name: "dest_bearer_type",
        kind: UInt8(min=0, max=8),
        since_version: INTERFACE_VERSION_34,
      })
    0x0008 =>
      Some({
        tag,
        name: "dest_telematics_id",
        kind: UInt16,
        since_version: INTERFACE_VERSION_34,
      })
    0x000D =>
      Some({
        tag,
        name: "source_addr_subunit",
        kind: UInt8(min=0, max=4),
        since_version: INTERFACE_VERSION_34,
      })
    0x000E =>
      Some({
        tag,
        name: "source_network_type",
        kind: UInt8(min=0, max=8),
        since_version: INTERFACE_VERSION_34,
      })
    0x000F =>
      Some({
        tag,
        name: "source_bearer_type",
        kind: UInt8(min=0, max=8),
        since_version: INTERFACE_VERSION_34,
      })
    0x0010 =>
      Some({
        tag,
        name: "source_telematics_id",
        kind: UInt8(min=0, max=255),
        since_version: INTERFACE_VERSION_34,
      })
    0x0017 =>
      Some({
        tag,
        name: "qos_time_to_live",
        kind: UInt32,
        since_version: INTERFACE_VERSION_34,
      })
    0x0019 =>
      Some({
        tag,
        name: "payload_type",
        kind: UInt8(min=0, max=1),
        since_version: INTERFACE_VERSION_34,
      })
    0x001D =>
      Some({
        tag,
        name: "additional_status_info_text",
        kind: COctet(min=1, max=256),
        since_version: INTERFACE_VERSION_34,
      })
    0x001E =>
      Some({
        tag,
        name: "receipted_message_id",
        kind: COctet(min=1, max=65),
        since_version: INTERFACE_VERSION_34,
      })
    0x0030 =>
      Some({
        tag,
        name: "ms_msg_wait_facilities",
        kind: UInt8(min=0, max=255),
        since_version: INTERFACE_VERSION_34,
      })
    0x0201 =>
      Some({
        tag,
        name: "privacy_indicator",
        kind: UInt8(min=0, max=3),
        since_version: INTERFACE_VERSION_34,
      })
    0x0202 =>
      Some({
        tag,
        name: "source_subaddress",
        kind: Octet(min=2, max=23),
        since_version: INTERFACE_VERSION_34,
      })
    0x0203 =>
      Some({
        tag,
        name: "dest_subaddress",
        kind: Octet(min=2, max=23),
        since_version: INTERFACE_VERSION_34,
      })
    0x0204 =>
      Some({
        tag,
        name: "user_message_reference",
        kind: UInt16,
        since_version: INTERFACE_VERSION_34,
      })
    0x0205 =>
      Some({
        tag,
        name: "user_response_code",
        kind: UInt8(min=0, max=255),
        since_version: INTERFACE_VERSION_34,
      })
    0x020A =>
      Some({
        tag,
        name: "source_port",
        kind: UInt16,
        since_version: INTERFACE_VERSION_34,
      })
    0x020B =>
      Some({
        tag,
        name: "destination_port",
        kind: UInt16,
        since_version: INTERFACE_VERSION_34,
      })
    0x020C =>
      Some({
        tag,
        name: "sar_msg_ref_num",
        kind: UInt16,
        since_version: INTERFACE_VERSION_34,
      })
    0x020D =>
      Some({
        tag,
        name: "language_indicator",
        kind: UInt8(min=0, max=5),
        since_version: INTERFACE_VERSION_34,
      })
    0x020E =>
      Some({
        tag,
        name: "sar_total_segments",
        kind: UInt8(min=1, max=255),
        since_version: INTERFACE_VERSION_34,
      })
    0x020F =>
      Some({
        tag,
        name: "sar_segment_seqnum",
        kind: UInt8(min=1, max=255),
        since_version: INTERFACE_VERSION_34,
      })
    0x0210 =>
      Some({
        tag,
        name: "sc_interface_version",
        kind: UInt8(min=0, max=255),
        since_version: INTERFACE_VERSION_34,
      })
    0x0302 =>
      Some({
        tag,
        name: "callback_num_pres_ind",
        kind: UInt8(min=0, max=15),
        since_version: INTERFACE_VERSION_34,
      })
    0x0303 =>
      Some({
        tag,
        name: "callback_num_atag",
        kind: Octet(min=1, max=65),
        since_version: INTERFACE_VERSION_34,
      })
    0x0304 =>
      Some({
        tag,
        name: "number_of_messages",
        kind: UInt8(min=0, max=99),
        since_version: INTERFACE_VERSION_34,
      })
    0x0381 =>
      Some({
        tag,
        name: "callback_num",
        kind: Octet(min=4, max=19),
        since_version: INTERFACE_VERSION_34,
      })
    0x0420 =>
      Some({
        tag,
        name: "dpf_result",
        kind: UInt8(min=0, max=1),
        since_version: INTERFACE_VERSION_34,
      })
    0x0421 =>
      Some({
        tag,
        name: "set_dpf",
        kind: UInt8(min=0, max=1),
        since_version: INTERFACE_VERSION_34,
      })
    0x0422 =>
      Some({
        tag,
        name: "ms_availability_status",
        kind: UInt8(min=0, max=2),
        since_version: INTERFACE_VERSION_34,
      })
    0x0423 =>
      Some({
        tag,
        name: "network_error_code",
        kind: NetworkErrorCode,
        since_version: INTERFACE_VERSION_34,
      })
    0x0424 =>
      Some({
        tag,
        name: "message_payload",
        kind: Octet(min=0, max=65535),
        since_version: INTERFACE_VERSION_34,
      })
    0x0425 =>
      Some({
        tag,
        name: "delivery_failure_reason",
        kind: UInt8(min=0, max=3),
        since_version: INTERFACE_VERSION_34,
      })
    0x0426 =>
      Some({
        tag,
        name: "more_messages_to_send",
        kind: UInt8(min=0, max=1),
        since_version: INTERFACE_VERSION_34,
      })
    0x0427 =>
      Some({
        tag,
        name: "message_state",
        kind: UInt8(min=1, max=8),
        since_version: INTERFACE_VERSION_34,
      })
    0x0428 =>
      Some({
        tag,
        name: "congestion_state",
        kind: UInt8(min=0, max=100),
        since_version: INTERFACE_VERSION_50,
      })
    0x0501 =>
      Some({
        tag,
        name: "ussd_service_op",
        kind: UInt8(min=0, max=31),
        since_version: INTERFACE_VERSION_34,
      })
    0x0600 =>
      Some({
        tag,
        name: "broadcast_channel_indicator",
        kind: UInt8(min=0, max=1),
        since_version: INTERFACE_VERSION_50,
      })
    0x0601 =>
      Some({
        tag,
        name: "broadcast_content_type",
        kind: Octet(min=3, max=3),
        since_version: INTERFACE_VERSION_50,
      })
    0x0602 =>
      Some({
        tag,
        name: "broadcast_content_type_info",
        kind: Octet(min=1, max=255),
        since_version: INTERFACE_VERSION_50,
      })
    0x0603 =>
      Some({
        tag,
        name: "broadcast_message_class",
        kind: UInt8(min=0, max=3),
        since_version: INTERFACE_VERSION_50,
      })
    0x0604 =>
      Some({
        tag,
        name: "broadcast_error_status",
        kind: UInt32,
        since_version: INTERFACE_VERSION_50,
      })
    0x0605 =>
      Some({
        tag,
        name: "broadcast_frequency_interval",
        kind: Octet(min=3, max=3),
        since_version: INTERFACE_VERSION_50,
      })
    0x0606 =>
      Some({
        tag,
        name: "broadcast_area_identifier",
        kind: Octet(min=2, max=101),
        since_version: INTERFACE_VERSION_50,
      })
    0x0607 =>
      Some({
        tag,
        name: "broadcast_rep_num",
        kind: UInt16,
        since_version: INTERFACE_VERSION_50,
      })
    0x0608 =>
      Some({
        tag,
        name: "broadcast_area_success",
        kind: UInt8(min=0, max=100),
        since_version: INTERFACE_VERSION_50,
      })
    0x0609 =>
      Some({
        tag,
        name: "broadcast_end_time",
        kind: COctet(min=1, max=17),
        since_version: INTERFACE_VERSION_50,
      })
    0x060A =>
      Some({
        tag,
        name: "broadcast_service_group",
        kind: Octet(min=1, max=255),
        since_version: INTERFACE_VERSION_50,
      })
    0x060B =>
      Some({
        tag,
        name: "billing_identification",
        kind: Octet(min=1, max=1024),
        since_version: INTERFACE_VERSION_50,
      })
    0x060D =>
      Some({
        tag,
        name: "source_network_id",
        kind: COctet(min=7, max=66),
        since_version: INTERFACE_VERSION_50,
      })
    0x060E =>
      Some({
        tag,
        name: "dest_network_id",
        kind: COctet(min=7, max=66),
        since_version: INTERFACE_VERSION_50,
      })
    0x0611 =>
      Some({
        tag,
        name: "dest_addr_np_resolution",
        kind: UInt8(min=0, max=2),
        since_version: INTERFACE_VERSION_50,
      })
    0x0612 =>
      Some({
        tag,
        name: "dest_addr_np_information",
        kind: Octet(min=1, max=10),
        since_version: INTERFACE_VERSION_50,
      })
    0x0613 =>
      Some({
        tag,
        name: "dest_addr_np_country",
        kind: Octet(min=1, max=5),
        since_version: INTERFACE_VERSION_50,
      })
    0x1201 =>
      Some({
        tag,
        name: "display_time",
        kind: UInt8(min=0, max=2),
        since_version: INTERFACE_VERSION_34,
      })
    0x1203 =>
      Some({
        tag,
        name: "sms_signal",
        kind: UInt16,
        since_version: INTERFACE_VERSION_34,
      })
    0x1204 =>
      Some({
        tag,
        name: "ms_validity",
        kind: Octet(min=1, max=4),
        since_version: INTERFACE_VERSION_34,
      })
    0x130C =>
      Some({
        tag,
        name: "alert_on_message_delivery",
        kind: EmptyOrUInt8,
        since_version: INTERFACE_VERSION_34,
      })
    0x1380 =>
      Some({
        tag,
        name: "its_reply_type",
        kind: UInt8(min=0, max=8),
        since_version: INTERFACE_VERSION_34,
      })
    0x1383 =>
      Some({
        tag,
        name: "its_session_info",
        kind: Octet(min=2, max=2),
        since_version: INTERFACE_VERSION_34,
      })
    _ => None
  }
}

///|
/// Validates a TLV against its official SMPP v3.4/v5.0 schema (exact length, value range,
/// NUL termination for C-Octet strings, and network error type bounds).
/// Vendor-specific TLVs (`0x1400..=0x3FFF`) are accepted as opaque extensions.
pub fn validate_tlv(tlv : Tlv) -> TlvValidationIssue? {
  match tlv_spec(tlv.tag) {
    None => None
    Some(spec) => {
      let len = tlv.value.length()
      match spec.kind {
        UInt8(min~, max~) =>
          if len != 1 {
            Some({
              tag: tlv.tag,
              tag_name: spec.name,
              reason: "expected 1-byte UInt8, got \{len} bytes",
            })
          } else {
            let v = tlv.value[0].to_int()
            if v < min || v > max {
              Some({
                tag: tlv.tag,
                tag_name: spec.name,
                reason: "value \{v} outside valid range \{min}..\{max}",
              })
            } else {
              None
            }
          }
        UInt16 =>
          if len != 2 {
            Some({
              tag: tlv.tag,
              tag_name: spec.name,
              reason: "expected 2-byte UInt16, got \{len} bytes",
            })
          } else {
            None
          }
        UInt32 =>
          if len != 4 {
            Some({
              tag: tlv.tag,
              tag_name: spec.name,
              reason: "expected 4-byte UInt32, got \{len} bytes",
            })
          } else {
            None
          }
        COctet(min~, max~) =>
          if len < min || len > max {
            Some({
              tag: tlv.tag,
              tag_name: spec.name,
              reason: "C-Octet length \{len} outside \{min}..\{max}",
            })
          } else if len == 0 || tlv.value[len - 1] != b'\x00' {
            Some({
              tag: tlv.tag,
              tag_name: spec.name,
              reason: "C-Octet TLV missing trailing NUL (0x00)",
            })
          } else {
            None
          }
        Octet(min~, max~) =>
          if len < min || len > max {
            Some({
              tag: tlv.tag,
              tag_name: spec.name,
              reason: "Octet length \{len} outside \{min}..\{max}",
            })
          } else {
            None
          }
        NetworkErrorCode =>
          if len != 3 {
            Some({
              tag: tlv.tag,
              tag_name: spec.name,
              reason: "network_error_code must be 3 bytes (1B type + 2B code), got \{len}",
            })
          } else {
            let net_type = tlv.value[0].to_int()
            if net_type < 1 || net_type > 9 {
              Some({
                tag: tlv.tag,
                tag_name: spec.name,
                reason: "network_error_code type \{net_type} outside standard 1..9",
              })
            } else {
              None
            }
          }
        EmptyOrUInt8 =>
          if len > 1 {
            Some({
              tag: tlv.tag,
              tag_name: spec.name,
              reason: "expected 0 or 1 byte, got \{len} bytes",
            })
          } else {
            None
          }
      }
    }
  }
}

///|
/// Formats a TLV's decoded semantic meaning for CLI/Web inspection tools.
pub fn decode_tlv_human(tlv : Tlv) -> String {
  match tlv.tag {
    0x0210 =>
      match tlv.as_u8() {
        Some(b'\x34') => "SMPP v3.4 (0x34)"
        Some(b'\x50') => "SMPP v5.0 (0x50)"
        Some(b'\x33') => "SMPP v3.3 (0x33)"
        Some(b) => "0x\{bytes_to_hex(Bytes::from_array([b]))}"
        None => bytes_to_hex(tlv.value)
      }
    0x0427 =>
      match tlv.as_u8() {
        Some(b) => "\{DlrState::from_tlv_byte(b).to_code()} (\{b.to_int()})"
        None => bytes_to_hex(tlv.value)
      }
    0x0423 =>
      if tlv.value.length() == 3 {
        let net = match tlv.value[0].to_int() {
          1 => "ANSI-136"
          2 => "IS-95"
          3 => "GSM"
          4 => "ANSI-136-Cause"
          5 => "IS-95-Cause"
          6 => "GSM-MAP"
          7 => "ANSI-41"
          8 => "SMPP-Error"
          9 => "Message-Center"
          n => "Type(\{n})"
        }
        let code = (tlv.value[1].to_int() << 8) | tlv.value[2].to_int()
        "\{net} error=\{code} (0x\{u16_to_hex(code.to_uint16())})"
      } else {
        bytes_to_hex(tlv.value)
      }
    0x0428 =>
      match tlv.as_u8() {
        Some(b) => "\{b.to_int()}% congestion"
        None => bytes_to_hex(tlv.value)
      }
    0x0608 =>
      match tlv.as_u8() {
        Some(b) => "\{b.to_int()}% broadcast areas succeeded"
        None => bytes_to_hex(tlv.value)
      }
    _ =>
      match tlv_spec(tlv.tag) {
        Some(spec) =>
          match spec.kind {
            UInt8(..) =>
              match tlv.as_u8() {
                Some(b) => "\{b.to_int()}"
                None => bytes_to_hex(tlv.value)
              }
            UInt16 =>
              match tlv.as_u16() {
                Some(u) => "\{u.to_int()} (0x\{u16_to_hex(u)})"
                None => bytes_to_hex(tlv.value)
              }
            UInt32 =>
              match tlv.as_u32() {
                Some(u) => "\{u} (0x\{u32_to_hex(u)})"
                None => bytes_to_hex(tlv.value)
              }
            COctet(..) => "\"\{tlv.as_c_string()}\""
            _ => "0x\{bytes_to_hex(tlv.value)} (\{tlv.value.length()}B)"
          }
        None => "0x\{bytes_to_hex(tlv.value)} (\{tlv.value.length()}B)"
      }
  }
}
