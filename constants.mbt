///|
/// Structured protocol and wire-decoding errors raised by `moonsmpp`.
#derive(Eq, Debug)
pub suberror SmppError {
  InvalidCommandLength(length~ : UInt32, min~ : UInt32, max~ : UInt32)
  TruncatedFrame(offset~ : Int32, needed~ : Int32, available~ : Int32)
  MissingNullTerminator(field~ : String, offset~ : Int32)
  FieldTooLong(field~ : String, length~ : Int32, max~ : Int32)
  TrailingBytes(offset~ : Int32, remaining~ : Int32)
  InvalidFieldValue(field~ : String, reason~ : String)
  TooManyTlvs(count~ : Int32, max~ : Int32)
  UnsupportedCharacter(ch~ : Char, encoding~ : String)
  InvalidEncoding(encoding~ : String, reason~ : String)
  InvalidHex(offset~ : Int32, reason~ : String)
  InvalidDlrFormat(reason~ : String)
  InvalidSessionState(state~ : String, command~ : String)
  WindowFull(in_flight~ : Int32, max_window~ : Int32)
}

///|
/// Configurable safety bounds for decoding untrusted SMPP byte streams.
#derive(Eq, Debug)
pub(all) struct DecodeLimits {
  max_pdu_length : Int32
  max_tlv_count : Int32
  max_dest_addresses : Int32
}

///|
/// Default wire decoding bounds (64 KiB max PDU, 128 TLVs, 255 destinations).
pub fn DecodeLimits::default() -> DecodeLimits {
  { max_pdu_length: 65536, max_tlv_count: 128, max_dest_addresses: 255, }
}

///|
/// SMPP v3.4 / v5.0 PDU command identifiers.
#derive(Eq, Debug)
pub(all) enum CommandId {
  GenericNack
  BindReceiver
  BindReceiverResp
  BindTransmitter
  BindTransmitterResp
  QuerySm
  QuerySmResp
  SubmitSm
  SubmitSmResp
  DeliverSm
  DeliverSmResp
  Unbind
  UnbindResp
  ReplaceSm
  ReplaceSmResp
  CancelSm
  CancelSmResp
  BindTransceiver
  BindTransceiverResp
  Outbind
  EnquireLink
  EnquireLinkResp
  SubmitMulti
  SubmitMultiResp
  AlertNotification
  DataSm
  DataSmResp
  BroadcastSm
  BroadcastSmResp
  QueryBroadcastSm
  QueryBroadcastSmResp
  CancelBroadcastSm
  CancelBroadcastSmResp
  Unknown(UInt32)
}

///|
pub fn CommandId::to_u32(self : CommandId) -> UInt32 {
  match self {
    GenericNack => 0x80000000U
    BindReceiver => 0x00000001U
    BindReceiverResp => 0x80000001U
    BindTransmitter => 0x00000002U
    BindTransmitterResp => 0x80000002U
    QuerySm => 0x00000003U
    QuerySmResp => 0x80000003U
    SubmitSm => 0x00000004U
    SubmitSmResp => 0x80000004U
    DeliverSm => 0x00000005U
    DeliverSmResp => 0x80000005U
    Unbind => 0x00000006U
    UnbindResp => 0x80000006U
    ReplaceSm => 0x00000007U
    ReplaceSmResp => 0x80000007U
    CancelSm => 0x00000008U
    CancelSmResp => 0x80000008U
    BindTransceiver => 0x00000009U
    BindTransceiverResp => 0x80000009U
    Outbind => 0x0000000BU
    EnquireLink => 0x00000015U
    EnquireLinkResp => 0x80000015U
    SubmitMulti => 0x00000021U
    SubmitMultiResp => 0x80000021U
    AlertNotification => 0x00000102U
    DataSm => 0x00000103U
    DataSmResp => 0x80000103U
    BroadcastSm => 0x00000111U
    BroadcastSmResp => 0x80000111U
    QueryBroadcastSm => 0x00000112U
    QueryBroadcastSmResp => 0x80000112U
    CancelBroadcastSm => 0x00000113U
    CancelBroadcastSmResp => 0x80000113U
    Unknown(raw) => raw
  }
}

///|
pub fn CommandId::from_u32(raw : UInt32) -> CommandId {
  match raw {
    0x80000000U => GenericNack
    0x00000001U => BindReceiver
    0x80000001U => BindReceiverResp
    0x00000002U => BindTransmitter
    0x80000002U => BindTransmitterResp
    0x00000003U => QuerySm
    0x80000003U => QuerySmResp
    0x00000004U => SubmitSm
    0x80000004U => SubmitSmResp
    0x00000005U => DeliverSm
    0x80000005U => DeliverSmResp
    0x00000006U => Unbind
    0x80000006U => UnbindResp
    0x00000007U => ReplaceSm
    0x80000007U => ReplaceSmResp
    0x00000008U => CancelSm
    0x80000008U => CancelSmResp
    0x00000009U => BindTransceiver
    0x80000009U => BindTransceiverResp
    0x0000000BU => Outbind
    0x00000015U => EnquireLink
    0x80000015U => EnquireLinkResp
    0x00000021U => SubmitMulti
    0x80000021U => SubmitMultiResp
    0x00000102U => AlertNotification
    0x00000103U => DataSm
    0x80000103U => DataSmResp
    0x00000111U => BroadcastSm
    0x80000111U => BroadcastSmResp
    0x00000112U => QueryBroadcastSm
    0x80000112U => QueryBroadcastSmResp
    0x00000113U => CancelBroadcastSm
    0x80000113U => CancelBroadcastSmResp
    _ => Unknown(raw)
  }
}

///|
/// Returns true if the response bit (bit 31, `0x80000000`) is set.
pub fn CommandId::is_response(self : CommandId) -> Bool {
  (self.to_u32() & 0x80000000U) != 0U
}

///|
/// Returns the matching response `CommandId` for request PDUs that expect one.
pub fn CommandId::response_id(self : CommandId) -> CommandId? {
  match self {
    BindReceiver => Some(BindReceiverResp)
    BindTransmitter => Some(BindTransmitterResp)
    BindTransceiver => Some(BindTransceiverResp)
    QuerySm => Some(QuerySmResp)
    SubmitSm => Some(SubmitSmResp)
    DeliverSm => Some(DeliverSmResp)
    Unbind => Some(UnbindResp)
    ReplaceSm => Some(ReplaceSmResp)
    CancelSm => Some(CancelSmResp)
    EnquireLink => Some(EnquireLinkResp)
    SubmitMulti => Some(SubmitMultiResp)
    DataSm => Some(DataSmResp)
    BroadcastSm => Some(BroadcastSmResp)
    QueryBroadcastSm => Some(QueryBroadcastSmResp)
    CancelBroadcastSm => Some(CancelBroadcastSmResp)
    _ => None
  }
}

///|
pub fn CommandId::name(self : CommandId) -> String {
  match self {
    GenericNack => "generic_nack"
    BindReceiver => "bind_receiver"
    BindReceiverResp => "bind_receiver_resp"
    BindTransmitter => "bind_transmitter"
    BindTransmitterResp => "bind_transmitter_resp"
    QuerySm => "query_sm"
    QuerySmResp => "query_sm_resp"
    SubmitSm => "submit_sm"
    SubmitSmResp => "submit_sm_resp"
    DeliverSm => "deliver_sm"
    DeliverSmResp => "deliver_sm_resp"
    Unbind => "unbind"
    UnbindResp => "unbind_resp"
    ReplaceSm => "replace_sm"
    ReplaceSmResp => "replace_sm_resp"
    CancelSm => "cancel_sm"
    CancelSmResp => "cancel_sm_resp"
    BindTransceiver => "bind_transceiver"
    BindTransceiverResp => "bind_transceiver_resp"
    Outbind => "outbind"
    EnquireLink => "enquire_link"
    EnquireLinkResp => "enquire_link_resp"
    SubmitMulti => "submit_multi"
    SubmitMultiResp => "submit_multi_resp"
    AlertNotification => "alert_notification"
    DataSm => "data_sm"
    DataSmResp => "data_sm_resp"
    BroadcastSm => "broadcast_sm"
    BroadcastSmResp => "broadcast_sm_resp"
    QueryBroadcastSm => "query_broadcast_sm"
    QueryBroadcastSmResp => "query_broadcast_sm_resp"
    CancelBroadcastSm => "cancel_broadcast_sm"
    CancelBroadcastSmResp => "cancel_broadcast_sm_resp"
    Unknown(raw) => "unknown(0x\{u32_to_hex(raw)})"
  }
}

///|
/// SMPP v3.4 / v5.0 command status codes.
#derive(Eq, Debug)
pub(all) enum CommandStatus {
  EsmeRok
  EsmeRinvmsglen
  EsmeRinvcmdlen
  EsmeRinvcmdid
  EsmeRinvbndsts
  EsmeRalybnd
  EsmeRinvprtflg
  EsmeRinvregdlvflg
  EsmeRsyserr
  EsmeRinvsrcadr
  EsmeRinvdstadr
  EsmeRinvmsgid
  EsmeRbindfail
  EsmeRinvpaswd
  EsmeRinvsysid
  EsmeRcancelfail
  EsmeRreplacefail
  EsmeRmsgqful
  EsmeRinvsertyp
  EsmeRinvnumdests
  EsmeRinvdlname
  EsmeRinvdestflag
  EsmeRinvsubrep
  EsmeRinvesmclass
  EsmeRcntsubdl
  EsmeRsubmitfail
  EsmeRinvsrcton
  EsmeRinvsrcnpi
  EsmeRinvdstton
  EsmeRinvdstnpi
  EsmeRinvsystyp
  EsmeRinvrepflag
  EsmeRinvnummsgs
  EsmeRthrottled
  EsmeRinvsched
  EsmeRinvexpiry
  EsmeRinvdftmsgid
  EsmeRxTAppn
  EsmeRxPAppn
  EsmeRxRAppn
  EsmeRqueryfail
  EsmeRinvoptparstream
  EsmeRoptparnotallwd
  EsmeRinvparlen
  EsmeRmissingoptparam
  EsmeRinvoptparamval
  EsmeRdeliveryfailure
  EsmeRunknownerr
  EsmeRsertypunauth
  EsmeRprohibited
  EsmeRsertypunavail
  EsmeRsertypdenied
  EsmeRinvdcs
  Unknown(UInt32)
}

///|
pub fn CommandStatus::to_u32(self : CommandStatus) -> UInt32 {
  match self {
    EsmeRok => 0x00000000U
    EsmeRinvmsglen => 0x00000001U
    EsmeRinvcmdlen => 0x00000002U
    EsmeRinvcmdid => 0x00000003U
    EsmeRinvbndsts => 0x00000004U
    EsmeRalybnd => 0x00000005U
    EsmeRinvprtflg => 0x00000006U
    EsmeRinvregdlvflg => 0x00000007U
    EsmeRsyserr => 0x00000008U
    EsmeRinvsrcadr => 0x0000000AU
    EsmeRinvdstadr => 0x0000000BU
    EsmeRinvmsgid => 0x0000000CU
    EsmeRbindfail => 0x0000000DU
    EsmeRinvpaswd => 0x0000000EU
    EsmeRinvsysid => 0x0000000FU
    EsmeRcancelfail => 0x00000011U
    EsmeRreplacefail => 0x00000013U
    EsmeRmsgqful => 0x00000014U
    EsmeRinvsertyp => 0x00000015U
    EsmeRinvnumdests => 0x00000033U
    EsmeRinvdlname => 0x00000034U
    EsmeRinvdestflag => 0x00000040U
    EsmeRinvsubrep => 0x00000042U
    EsmeRinvesmclass => 0x00000043U
    EsmeRcntsubdl => 0x00000044U
    EsmeRsubmitfail => 0x00000045U
    EsmeRinvsrcton => 0x00000048U
    EsmeRinvsrcnpi => 0x00000049U
    EsmeRinvdstton => 0x00000050U
    EsmeRinvdstnpi => 0x00000051U
    EsmeRinvsystyp => 0x00000053U
    EsmeRinvrepflag => 0x00000054U
    EsmeRinvnummsgs => 0x00000055U
    EsmeRthrottled => 0x00000058U
    EsmeRinvsched => 0x00000061U
    EsmeRinvexpiry => 0x00000062U
    EsmeRinvdftmsgid => 0x00000063U
    EsmeRxTAppn => 0x00000064U
    EsmeRxPAppn => 0x00000065U
    EsmeRxRAppn => 0x00000066U
    EsmeRqueryfail => 0x00000067U
    EsmeRinvoptparstream => 0x000000C0U
    EsmeRoptparnotallwd => 0x000000C1U
    EsmeRinvparlen => 0x000000C2U
    EsmeRmissingoptparam => 0x000000C3U
    EsmeRinvoptparamval => 0x000000C4U
    EsmeRdeliveryfailure => 0x000000FEU
    EsmeRunknownerr => 0x000000FFU
    EsmeRsertypunauth => 0x00000100U
    EsmeRprohibited => 0x00000101U
    EsmeRsertypunavail => 0x00000102U
    EsmeRsertypdenied => 0x00000103U
    EsmeRinvdcs => 0x00000104U
    Unknown(raw) => raw
  }
}

///|
pub fn CommandStatus::from_u32(raw : UInt32) -> CommandStatus {
  match raw {
    0x00000000U => EsmeRok
    0x00000001U => EsmeRinvmsglen
    0x00000002U => EsmeRinvcmdlen
    0x00000003U => EsmeRinvcmdid
    0x00000004U => EsmeRinvbndsts
    0x00000005U => EsmeRalybnd
    0x00000006U => EsmeRinvprtflg
    0x00000007U => EsmeRinvregdlvflg
    0x00000008U => EsmeRsyserr
    0x0000000AU => EsmeRinvsrcadr
    0x0000000BU => EsmeRinvdstadr
    0x0000000CU => EsmeRinvmsgid
    0x0000000DU => EsmeRbindfail
    0x0000000EU => EsmeRinvpaswd
    0x0000000FU => EsmeRinvsysid
    0x00000011U => EsmeRcancelfail
    0x00000013U => EsmeRreplacefail
    0x00000014U => EsmeRmsgqful
    0x00000015U => EsmeRinvsertyp
    0x00000033U => EsmeRinvnumdests
    0x00000034U => EsmeRinvdlname
    0x00000040U => EsmeRinvdestflag
    0x00000042U => EsmeRinvsubrep
    0x00000043U => EsmeRinvesmclass
    0x00000044U => EsmeRcntsubdl
    0x00000045U => EsmeRsubmitfail
    0x00000048U => EsmeRinvsrcton
    0x00000049U => EsmeRinvsrcnpi
    0x00000050U => EsmeRinvdstton
    0x00000051U => EsmeRinvdstnpi
    0x00000053U => EsmeRinvsystyp
    0x00000054U => EsmeRinvrepflag
    0x00000055U => EsmeRinvnummsgs
    0x00000058U => EsmeRthrottled
    0x00000061U => EsmeRinvsched
    0x00000062U => EsmeRinvexpiry
    0x00000063U => EsmeRinvdftmsgid
    0x00000064U => EsmeRxTAppn
    0x00000065U => EsmeRxPAppn
    0x00000066U => EsmeRxRAppn
    0x00000067U => EsmeRqueryfail
    0x000000C0U => EsmeRinvoptparstream
    0x000000C1U => EsmeRoptparnotallwd
    0x000000C2U => EsmeRinvparlen
    0x000000C3U => EsmeRmissingoptparam
    0x000000C4U => EsmeRinvoptparamval
    0x000000FEU => EsmeRdeliveryfailure
    0x000000FFU => EsmeRunknownerr
    0x00000100U => EsmeRsertypunauth
    0x00000101U => EsmeRprohibited
    0x00000102U => EsmeRsertypunavail
    0x00000103U => EsmeRsertypdenied
    0x00000104U => EsmeRinvdcs
    _ => Unknown(raw)
  }
}

///|
pub fn CommandStatus::is_ok(self : CommandStatus) -> Bool {
  self == EsmeRok
}

///|
pub fn CommandStatus::name(self : CommandStatus) -> String {
  match self {
    EsmeRok => "ESME_ROK"
    EsmeRinvmsglen => "ESME_RINVMSGLEN"
    EsmeRinvcmdlen => "ESME_RINVCMDLEN"
    EsmeRinvcmdid => "ESME_RINVCMDID"
    EsmeRinvbndsts => "ESME_RINVBNDSTS"
    EsmeRalybnd => "ESME_RALYBND"
    EsmeRinvprtflg => "ESME_RINVPRTFLG"
    EsmeRinvregdlvflg => "ESME_RINVREGDLVFLG"
    EsmeRsyserr => "ESME_RSYSERR"
    EsmeRinvsrcadr => "ESME_RINVSRCADR"
    EsmeRinvdstadr => "ESME_RINVDSTADR"
    EsmeRinvmsgid => "ESME_RINVMSGID"
    EsmeRbindfail => "ESME_RBINDFAIL"
    EsmeRinvpaswd => "ESME_RINVPASWD"
    EsmeRinvsysid => "ESME_RINVSYSID"
    EsmeRcancelfail => "ESME_RCANCELFAIL"
    EsmeRreplacefail => "ESME_RREPLACEFAIL"
    EsmeRmsgqful => "ESME_RMSGQFUL"
    EsmeRinvsertyp => "ESME_RINVSERTYP"
    EsmeRinvnumdests => "ESME_RINVNUMDESTS"
    EsmeRinvdlname => "ESME_RINVDLNAME"
    EsmeRinvdestflag => "ESME_RINVDESTFLAG"
    EsmeRinvsubrep => "ESME_RINVSUBREP"
    EsmeRinvesmclass => "ESME_RINVESMCLASS"
    EsmeRcntsubdl => "ESME_RCNTSUBDL"
    EsmeRsubmitfail => "ESME_RSUBMITFAIL"
    EsmeRinvsrcton => "ESME_RINVSRCTON"
    EsmeRinvsrcnpi => "ESME_RINVSRCNPI"
    EsmeRinvdstton => "ESME_RINVDSTTON"
    EsmeRinvdstnpi => "ESME_RINVDSTNPI"
    EsmeRinvsystyp => "ESME_RINVSYSTYP"
    EsmeRinvrepflag => "ESME_RINVREPFLAG"
    EsmeRinvnummsgs => "ESME_RINVNUMMSGS"
    EsmeRthrottled => "ESME_RTHROTTLED"
    EsmeRinvsched => "ESME_RINVSCHED"
    EsmeRinvexpiry => "ESME_RINVEXPIRY"
    EsmeRinvdftmsgid => "ESME_RINVDFTMSGID"
    EsmeRxTAppn => "ESME_RX_T_APPN"
    EsmeRxPAppn => "ESME_RX_P_APPN"
    EsmeRxRAppn => "ESME_RX_R_APPN"
    EsmeRqueryfail => "ESME_RQUERYFAIL"
    EsmeRinvoptparstream => "ESME_RINVOPTPARSTREAM"
    EsmeRoptparnotallwd => "ESME_ROPTPARNOTALLWD"
    EsmeRinvparlen => "ESME_RINVPARLEN"
    EsmeRmissingoptparam => "ESME_RMISSINGOPTPARAM"
    EsmeRinvoptparamval => "ESME_RINVOPTPARAMVAL"
    EsmeRdeliveryfailure => "ESME_RDELIVERYFAILURE"
    EsmeRunknownerr => "ESME_RUNKNOWNERR"
    EsmeRsertypunauth => "ESME_RSERTYPUNAUTH"
    EsmeRprohibited => "ESME_RPROHIBITED"
    EsmeRsertypunavail => "ESME_RSERTYPUNAVAIL"
    EsmeRsertypdenied => "ESME_RSERTYPDENIED"
    EsmeRinvdcs => "ESME_RINVDCS"
    Unknown(raw) => "ESME_STATUS(0x\{u32_to_hex(raw)})"
  }
}

///|
/// Type of Number (TON) per SMPP v3.4 Section 5.2.5.
#derive(Eq, Debug)
pub(all) enum Ton {
  Unknown
  International
  National
  NetworkSpecific
  SubscriberNumber
  Alphanumeric
  Abbreviated
  Other(Byte)
}

///|
pub fn Ton::to_byte(self : Ton) -> Byte {
  match self {
    Unknown => b'\x00'
    International => b'\x01'
    National => b'\x02'
    NetworkSpecific => b'\x03'
    SubscriberNumber => b'\x04'
    Alphanumeric => b'\x05'
    Abbreviated => b'\x06'
    Other(b) => b
  }
}

///|
pub fn Ton::from_byte(b : Byte) -> Ton {
  match b {
    b'\x00' => Unknown
    b'\x01' => International
    b'\x02' => National
    b'\x03' => NetworkSpecific
    b'\x04' => SubscriberNumber
    b'\x05' => Alphanumeric
    b'\x06' => Abbreviated
    _ => Other(b)
  }
}

///|
/// Numbering Plan Indicator (NPI) per SMPP v3.4 Section 5.2.6.
#derive(Eq, Debug)
pub(all) enum Npi {
  Unknown
  Isdn
  Data
  Telex
  LandMobile
  National
  Private
  Ermes
  Internet
  WapClientId
  Other(Byte)
}

///|
pub fn Npi::to_byte(self : Npi) -> Byte {
  match self {
    Unknown => b'\x00'
    Isdn => b'\x01'
    Data => b'\x03'
    Telex => b'\x04'
    LandMobile => b'\x06'
    National => b'\x08'
    Private => b'\x09'
    Ermes => b'\x0A'
    Internet => b'\x0E'
    WapClientId => b'\x12'
    Other(b) => b
  }
}

///|
pub fn Npi::from_byte(b : Byte) -> Npi {
  match b {
    b'\x00' => Unknown
    b'\x01' => Isdn
    b'\x03' => Data
    b'\x04' => Telex
    b'\x06' => LandMobile
    b'\x08' => National
    b'\x09' => Private
    b'\x0A' => Ermes
    b'\x0E' => Internet
    b'\x12' => WapClientId
    _ => Other(b)
  }
}

///|
/// SMPP TON/NPI/address triple.
#derive(Eq, Debug)
pub(all) struct Address {
  ton : Ton
  npi : Npi
  addr : String
}

///|
pub fn Address::new(ton : Ton, npi : Npi, addr : String) -> Address {
  { ton, npi, addr, }
}

///|
pub fn Address::international(addr : String) -> Address {
  { ton: International, npi: Isdn, addr, }
}

///|
pub fn Address::alphanumeric(addr : String) -> Address {
  { ton: Alphanumeric, npi: Unknown, addr, }
}

///|
/// SMPP `data_coding` values per SMPP v3.4 Section 5.2.19.
#derive(Eq, Debug)
pub(all) enum DataCoding {
  SmscDefault
  Ia5Ascii
  OctetUnspecifiedB
  Latin1
  OctetUnspecified
  Jis
  Cyrillic
  LatinHebrew
  Ucs2
  Pictogram
  Iso2022Jp
  ExtendedKanji
  KsC5601
  Raw(Byte)
}

///|
pub fn DataCoding::to_byte(self : DataCoding) -> Byte {
  match self {
    SmscDefault => b'\x00'
    Ia5Ascii => b'\x01'
    OctetUnspecifiedB => b'\x02'
    Latin1 => b'\x03'
    OctetUnspecified => b'\x04'
    Jis => b'\x05'
    Cyrillic => b'\x06'
    LatinHebrew => b'\x07'
    Ucs2 => b'\x08'
    Pictogram => b'\x09'
    Iso2022Jp => b'\x0A'
    ExtendedKanji => b'\x0D'
    KsC5601 => b'\x0E'
    Raw(b) => b
  }
}

///|
pub fn DataCoding::from_byte(b : Byte) -> DataCoding {
  match b {
    b'\x00' => SmscDefault
    b'\x01' => Ia5Ascii
    b'\x02' => OctetUnspecifiedB
    b'\x03' => Latin1
    b'\x04' => OctetUnspecified
    b'\x05' => Jis
    b'\x06' => Cyrillic
    b'\x07' => LatinHebrew
    b'\x08' => Ucs2
    b'\x09' => Pictogram
    b'\x0A' => Iso2022Jp
    b'\x0D' => ExtendedKanji
    b'\x0E' => KsC5601
    _ => Raw(b)
  }
}

///|
/// ESM Class bitmask helpers per SMPP v3.4 Section 5.2.12.
pub const ESM_MODE_MASK : Byte = b'\x03'

///|
pub const ESM_TYPE_MASK : Byte = b'\x3C'

///|
pub const ESM_TYPE_SMSC_DLR : Byte = b'\x04'

///|
pub const ESM_FEATURE_UDHI : Byte = b'\x40'

///|
pub const ESM_FEATURE_REPLY_PATH : Byte = b'\x80'

///|
/// Returns true if `esm_class` indicates a User Data Header (UDHI bit 6).
pub fn esm_has_udhi(esm_class : Byte) -> Bool {
  (esm_class.to_int() & ESM_FEATURE_UDHI.to_int()) != 0
}

///|
/// Returns true if `esm_class` indicates an SMSC Delivery Receipt.
pub fn esm_is_delivery_receipt(esm_class : Byte) -> Bool {
  (esm_class.to_int() & ESM_TYPE_MASK.to_int()) == ESM_TYPE_SMSC_DLR.to_int()
}

///|
/// Returns `esm_class` with the UDHI bit set.
pub fn esm_with_udhi(esm_class : Byte) -> Byte {
  (esm_class.to_int() | ESM_FEATURE_UDHI.to_int()).to_byte()
}

///|
/// SMPP interface version constants (`0x34` = v3.4, `0x50` = v5.0).
pub const INTERFACE_VERSION_34 : Byte = b'\x34'

///|
pub const INTERFACE_VERSION_50 : Byte = b'\x50'

///|
/// Internal hex formatting helpers.
fn nibble_to_hex(n : Int32) -> Char {
  match n & 0xF {
    0 => '0'
    1 => '1'
    2 => '2'
    3 => '3'
    4 => '4'
    5 => '5'
    6 => '6'
    7 => '7'
    8 => '8'
    9 => '9'
    10 => 'a'
    11 => 'b'
    12 => 'c'
    13 => 'd'
    14 => 'e'
    _ => 'f'
  }
}

///|
pub fn u32_to_hex(v : UInt32) -> String {
  let sb = StringBuilder()
  for shift in [28, 24, 20, 16, 12, 8, 4, 0] {
    sb.write_char(nibble_to_hex(((v >> shift) & 0xFU).reinterpret_as_int()))
  }
  sb.to_string()
}

///|
pub fn u16_to_hex(v : UInt16) -> String {
  let n = v.to_int()
  let sb = StringBuilder()
  for shift in [12, 8, 4, 0] {
    sb.write_char(nibble_to_hex((n >> shift) & 0xF))
  }
  sb.to_string()
}

///|
/// Encodes bytes into lowercase hexadecimal string.
pub fn bytes_to_hex(data : Bytes) -> String {
  let sb = StringBuilder()
  for i in 0..<data.length() {
    let b = data[i].to_int()
    sb.write_char(nibble_to_hex((b >> 4) & 0xF))
    sb.write_char(nibble_to_hex(b & 0xF))
  }
  sb.to_string()
}

///|
fn hex_char_val(c : Char) -> Int32? {
  let code = c.to_int()
  if code >= 48 && code <= 57 {
    Some(code - 48)
  } else if code >= 65 && code <= 70 {
    Some(code - 55)
  } else if code >= 97 && code <= 102 {
    Some(code - 87)
  } else {
    None
  }
}

///|
/// Decodes a hexadecimal string (ignoring ASCII whitespace) into `Bytes`.
pub fn hex_to_bytes(hex : String) -> Bytes raise SmppError {
  let buf = Buffer()
  let mut high : Int32? = None
  let mut idx = 0
  for ch in hex {
    if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
      idx += 1
      continue
    }
    match hex_char_val(ch) {
      None =>
        raise InvalidHex(
          offset=idx,
          reason="unexpected non-hex character '\{ch}'",
        )
      Some(v) =>
        match high {
          None => high = Some(v)
          Some(h) => {
            buf.write_byte(((h << 4) | v).to_byte())
            high = None
          }
        }
    }
    idx += 1
  }
  if high is Some(_) {
    raise InvalidHex(offset=idx, reason="odd number of hex digits")
  }
  buf.to_bytes()
}
