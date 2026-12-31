///|
/// Fixed 16-byte SMPP PDU header.
#derive(Eq, Debug)
pub(all) struct PduHeader {
  command_length : UInt32
  command_id : CommandId
  command_status : CommandStatus
  sequence_number : UInt32
}

///|
/// Shared body for `bind_transmitter`, `bind_receiver`, and `bind_transceiver`.
#derive(Eq, Debug)
pub(all) struct BindRequest {
  system_id : String
  password : String
  system_type : String
  interface_version : Byte
  addr_ton : Ton
  addr_npi : Npi
  address_range : String
}

///|
pub fn BindRequest::new(
  system_id : String,
  password : String,
  system_type~ : String = "",
  interface_version~ : Byte = INTERFACE_VERSION_34,
  addr_ton~ : Ton = Unknown,
  addr_npi~ : Npi = Unknown,
  address_range~ : String = "",
) -> BindRequest {
  {
    system_id,
    password,
    system_type,
    interface_version,
    addr_ton,
    addr_npi,
    address_range,
  }
}

///|
/// Shared body for `bind_*_resp`.
#derive(Eq, Debug)
pub(all) struct BindResponse {
  system_id : String
}

///|
/// Body for `outbind`.
#derive(Eq, Debug)
pub(all) struct OutbindBody {
  system_id : String
  password : String
}

///|
/// Body for `submit_sm` and `deliver_sm` (identical mandatory field layout).
#derive(Eq, Debug)
pub(all) struct ShortMessagePdu {
  service_type : String
  source_addr : Address
  dest_addr : Address
  esm_class : Byte
  protocol_id : Byte
  priority_flag : Byte
  schedule_delivery_time : String
  validity_period : String
  registered_delivery : Byte
  replace_if_present_flag : Byte
  data_coding : DataCoding
  sm_default_msg_id : Byte
  short_message : Bytes
}

///|
pub fn ShortMessagePdu::new(
  source_addr : Address,
  dest_addr : Address,
  short_message : Bytes,
  service_type~ : String = "",
  esm_class~ : Byte = b'\x00',
  protocol_id~ : Byte = b'\x00',
  priority_flag~ : Byte = b'\x00',
  schedule_delivery_time~ : String = "",
  validity_period~ : String = "",
  registered_delivery~ : Byte = b'\x00',
  replace_if_present_flag~ : Byte = b'\x00',
  data_coding~ : DataCoding = SmscDefault,
  sm_default_msg_id~ : Byte = b'\x00',
) -> ShortMessagePdu {
  {
    service_type,
    source_addr,
    dest_addr,
    esm_class,
    protocol_id,
    priority_flag,
    schedule_delivery_time,
    validity_period,
    registered_delivery,
    replace_if_present_flag,
    data_coding,
    sm_default_msg_id,
    short_message,
  }
}

///|
/// Body for `submit_sm_resp`, `deliver_sm_resp`, and `data_sm_resp`.
#derive(Eq, Debug)
pub(all) struct MessageIdResponse {
  message_id : String
}

///|
/// Destination entry for `submit_multi`.
#derive(Eq, Debug)
pub(all) enum DestinationAddress {
  Sme(Address)
  DistributionList(String)
}

///|
/// Unsuccessful SME entry in `submit_multi_resp`.
#derive(Eq, Debug)
pub(all) struct UnsuccessSme {
  dest_addr : Address
  error_status_code : CommandStatus
}

///|
/// Body for `submit_multi`.
#derive(Eq, Debug)
pub(all) struct SubmitMultiBody {
  service_type : String
  source_addr : Address
  dest_addresses : Array[DestinationAddress]
  esm_class : Byte
  protocol_id : Byte
  priority_flag : Byte
  schedule_delivery_time : String
  validity_period : String
  registered_delivery : Byte
  replace_if_present_flag : Byte
  data_coding : DataCoding
  sm_default_msg_id : Byte
  short_message : Bytes
}

///|
/// Body for `submit_multi_resp`.
#derive(Eq, Debug)
pub(all) struct SubmitMultiRespBody {
  message_id : String
  unsuccess_smes : Array[UnsuccessSme]
}

///|
/// Body for `query_sm`.
#derive(Eq, Debug)
pub(all) struct QuerySmBody {
  message_id : String
  source_addr : Address
}

///|
/// Body for `query_sm_resp`.
#derive(Eq, Debug)
pub(all) struct QuerySmRespBody {
  message_id : String
  final_date : String
  message_state : Byte
  error_code : Byte
}

///|
/// Body for `cancel_sm`.
#derive(Eq, Debug)
pub(all) struct CancelSmBody {
  service_type : String
  message_id : String
  source_addr : Address
  dest_addr : Address
}

///|
/// Body for `replace_sm`.
#derive(Eq, Debug)
pub(all) struct ReplaceSmBody {
  message_id : String
  source_addr : Address
  schedule_delivery_time : String
  validity_period : String
  registered_delivery : Byte
  sm_default_msg_id : Byte
  short_message : Bytes
}

///|
/// Body for `data_sm`.
#derive(Eq, Debug)
pub(all) struct DataSmBody {
  service_type : String
  source_addr : Address
  dest_addr : Address
  esm_class : Byte
  registered_delivery : Byte
  data_coding : DataCoding
}

///|
/// Body for `alert_notification`.
#derive(Eq, Debug)
pub(all) struct AlertNotificationBody {
  source_addr : Address
  esme_addr : Address
}

///|
/// Body for SMPP v5.0 `broadcast_sm` (mandatory fields; area/content/frequency carried via TLVs).
#derive(Eq, Debug)
pub(all) struct BroadcastSmBody {
  service_type : String
  source_addr : Address
  message_id : String
  priority_flag : Byte
  schedule_delivery_time : String
  validity_period : String
  replace_if_present_flag : Byte
  data_coding : DataCoding
  sm_default_msg_id : Byte
}

///|
/// Body for SMPP v5.0 `query_broadcast_sm`.
#derive(Eq, Debug)
pub(all) struct QueryBroadcastSmBody {
  message_id : String
  source_addr : Address
}

///|
/// Body for SMPP v5.0 `cancel_broadcast_sm`.
#derive(Eq, Debug)
pub(all) struct CancelBroadcastSmBody {
  service_type : String
  message_id : String
  source_addr : Address
}

///|
/// Typed SMPP PDU payload variants.
#derive(Eq, Debug)
pub(all) enum PduBody {
  Empty
  BindTransmitter(BindRequest)
  BindReceiver(BindRequest)
  BindTransceiver(BindRequest)
  BindTransmitterResp(BindResponse)
  BindReceiverResp(BindResponse)
  BindTransceiverResp(BindResponse)
  Outbind(OutbindBody)
  SubmitSm(ShortMessagePdu)
  SubmitSmResp(MessageIdResponse)
  DeliverSm(ShortMessagePdu)
  DeliverSmResp(MessageIdResponse)
  SubmitMulti(SubmitMultiBody)
  SubmitMultiResp(SubmitMultiRespBody)
  QuerySm(QuerySmBody)
  QuerySmResp(QuerySmRespBody)
  CancelSm(CancelSmBody)
  ReplaceSm(ReplaceSmBody)
  DataSm(DataSmBody)
  DataSmResp(MessageIdResponse)
  AlertNotification(AlertNotificationBody)
  BroadcastSm(BroadcastSmBody)
  BroadcastSmResp(MessageIdResponse)
  QueryBroadcastSm(QueryBroadcastSmBody)
  QueryBroadcastSmResp(MessageIdResponse)
  CancelBroadcastSm(CancelBroadcastSmBody)
  Raw(Bytes)
}

///|
/// Complete decoded or constructible SMPP PDU (header metadata + typed body + optional TLVs).
#derive(Eq, Debug)
pub(all) struct Pdu {
  command_id : CommandId
  command_status : CommandStatus
  sequence_number : UInt32
  body : PduBody
  tlvs : Array[Tlv]
}

///|
pub fn Pdu::new(
  command_id : CommandId,
  sequence_number : UInt32,
  body : PduBody,
  command_status~ : CommandStatus = EsmeRok,
  tlvs~ : Array[Tlv] = [],
) -> Pdu {
  { command_id, command_status, sequence_number, body, tlvs, }
}

///|
pub fn Pdu::enquire_link(sequence_number : UInt32) -> Pdu {
  Pdu::new(EnquireLink, sequence_number, Empty)
}

///|
pub fn Pdu::enquire_link_resp(
  sequence_number : UInt32,
  status~ : CommandStatus = EsmeRok,
) -> Pdu {
  Pdu::new(EnquireLinkResp, sequence_number, Empty, command_status=status)
}

///|
pub fn Pdu::unbind(sequence_number : UInt32) -> Pdu {
  Pdu::new(Unbind, sequence_number, Empty)
}

///|
pub fn Pdu::unbind_resp(
  sequence_number : UInt32,
  status~ : CommandStatus = EsmeRok,
) -> Pdu {
  Pdu::new(UnbindResp, sequence_number, Empty, command_status=status)
}

///|
pub fn Pdu::generic_nack(
  sequence_number : UInt32,
  status : CommandStatus,
) -> Pdu {
  Pdu::new(GenericNack, sequence_number, Empty, command_status=status)
}

///|
/// Returns the effective message payload bytes for a `submit_sm` / `deliver_sm`,
/// falling back to the `message_payload` TLV (`0x0424`) when `short_message` is empty.
pub fn Pdu::effective_payload(self : Pdu) -> Bytes {
  match self.body {
    SubmitSm(sm) | DeliverSm(sm) =>
      if sm.short_message.length() > 0 {
        sm.short_message
      } else {
        match find_tlv(self.tlvs, TAG_MESSAGE_PAYLOAD) {
          Some(t) => t.value
          None => b""
        }
      }
    SubmitMulti(sm) =>
      if sm.short_message.length() > 0 {
        sm.short_message
      } else {
        match find_tlv(self.tlvs, TAG_MESSAGE_PAYLOAD) {
          Some(t) => t.value
          None => b""
        }
      }
    DataSm(_) | BroadcastSm(_) =>
      match find_tlv(self.tlvs, TAG_MESSAGE_PAYLOAD) {
        Some(t) => t.value
        None => b""
      }
    _ => b""
  }
}
