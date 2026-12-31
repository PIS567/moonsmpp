///|
priv struct ByteReader {
  data : Bytes
  mut pos : Int32
  end : Int32
}

///|
fn ByteReader::new(data : Bytes, start : Int32, end : Int32) -> ByteReader {
  { data, pos: start, end, }
}

///|
fn ByteReader::remaining(self : ByteReader) -> Int32 {
  self.end - self.pos
}

///|
fn ByteReader::read_u8(self : ByteReader) -> Byte raise SmppError {
  if self.pos >= self.end {
    raise TruncatedFrame(offset=self.pos, needed=1, available=self.remaining())
  }
  let b = self.data[self.pos]
  self.pos += 1
  b
}

///|
fn ByteReader::read_u16_be(self : ByteReader) -> UInt16 raise SmppError {
  if self.remaining() < 2 {
    raise TruncatedFrame(offset=self.pos, needed=2, available=self.remaining())
  }
  let hi = self.data[self.pos].to_int()
  let lo = self.data[self.pos + 1].to_int()
  self.pos += 2
  ((hi << 8) | lo).to_uint16()
}

///|
fn ByteReader::read_u32_be(self : ByteReader) -> UInt32 raise SmppError {
  if self.remaining() < 4 {
    raise TruncatedFrame(offset=self.pos, needed=4, available=self.remaining())
  }
  let b0 = self.data[self.pos].to_uint()
  let b1 = self.data[self.pos + 1].to_uint()
  let b2 = self.data[self.pos + 2].to_uint()
  let b3 = self.data[self.pos + 3].to_uint()
  self.pos += 4
  (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
}

///|
fn ByteReader::read_bytes(
  self : ByteReader,
  len : Int32,
) -> Bytes raise SmppError {
  if len < 0 || self.remaining() < len {
    raise TruncatedFrame(
      offset=self.pos,
      needed=len,
      available=self.remaining(),
    )
  }
  let out = Bytes::makei(len, i => self.data[self.pos + i])
  self.pos += len
  out
}

///|
/// Reads a NUL-terminated C-Octet string, enforcing SMPP's max octet length
/// (including the NUL terminator, per SMPP v3.4 specification).
fn ByteReader::read_c_string(
  self : ByteReader,
  field : String,
  max_with_nul : Int32,
) -> String raise SmppError {
  let start = self.pos
  let mut i = start
  while i < self.end && self.data[i] != b'\x00' {
    i += 1
  }
  if i >= self.end {
    raise MissingNullTerminator(field~, offset=start)
  }
  let total_octets = i - start + 1
  if total_octets > max_with_nul {
    raise FieldTooLong(field~, length=total_octets, max=max_with_nul)
  }
  let s = ascii_bytes_to_string(self.data, start, i)
  self.pos = i + 1
  s
}

///|
fn ByteReader::read_address(
  self : ByteReader,
  field : String,
  max_with_nul : Int32,
) -> Address raise SmppError {
  let ton = Ton::from_byte(self.read_u8())
  let npi = Npi::from_byte(self.read_u8())
  let addr = self.read_c_string(field, max_with_nul)
  { ton, npi, addr, }
}

///|
fn write_c_string(
  buf : Buffer,
  field : String,
  s : String,
  max_with_nul : Int32,
) -> Unit raise SmppError {
  let len_with_nul = s.length() + 1
  if len_with_nul > max_with_nul {
    raise FieldTooLong(field~, length=len_with_nul, max=max_with_nul)
  }
  for ch in s {
    let code = ch.to_int()
    if code == 0 || code > 0xFF {
      raise InvalidFieldValue(
        field~,
        reason="C-Octet string contains NUL or non-byte character",
      )
    }
    buf.write_byte(code.to_byte())
  }
  buf.write_byte(b'\x00')
}

///|
fn write_address(
  buf : Buffer,
  field : String,
  addr : Address,
  max_with_nul : Int32,
) -> Unit raise SmppError {
  buf.write_byte(addr.ton.to_byte())
  buf.write_byte(addr.npi.to_byte())
  write_c_string(buf, field, addr.addr, max_with_nul)
}

///|
fn write_short_message_body(
  buf : Buffer,
  sm : ShortMessagePdu,
) -> Unit raise SmppError {
  write_c_string(buf, "service_type", sm.service_type, 6)
  write_address(buf, "source_addr", sm.source_addr, 21)
  write_address(buf, "destination_addr", sm.dest_addr, 21)
  buf.write_byte(sm.esm_class)
  buf.write_byte(sm.protocol_id)
  buf.write_byte(sm.priority_flag)
  write_c_string(buf, "schedule_delivery_time", sm.schedule_delivery_time, 17)
  write_c_string(buf, "validity_period", sm.validity_period, 17)
  buf.write_byte(sm.registered_delivery)
  buf.write_byte(sm.replace_if_present_flag)
  buf.write_byte(sm.data_coding.to_byte())
  buf.write_byte(sm.sm_default_msg_id)
  if sm.short_message.length() > 254 {
    raise FieldTooLong(
      field="short_message",
      length=sm.short_message.length(),
      max=254,
    )
  }
  buf.write_byte(sm.short_message.length().to_byte())
  buf.write_bytesview(sm.short_message[:])
}

///|
fn read_short_message_body(r : ByteReader) -> ShortMessagePdu raise SmppError {
  let service_type = r.read_c_string("service_type", 6)
  let source_addr = r.read_address("source_addr", 21)
  let dest_addr = r.read_address("destination_addr", 21)
  let esm_class = r.read_u8()
  let protocol_id = r.read_u8()
  let priority_flag = r.read_u8()
  let schedule_delivery_time = r.read_c_string("schedule_delivery_time", 17)
  let validity_period = r.read_c_string("validity_period", 17)
  let registered_delivery = r.read_u8()
  let replace_if_present_flag = r.read_u8()
  let data_coding = DataCoding::from_byte(r.read_u8())
  let sm_default_msg_id = r.read_u8()
  let sm_length = r.read_u8().to_int()
  if sm_length > 254 {
    raise FieldTooLong(field="short_message", length=sm_length, max=254)
  }
  let short_message = r.read_bytes(sm_length)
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
fn write_bind_request(buf : Buffer, b : BindRequest) -> Unit raise SmppError {
  write_c_string(buf, "system_id", b.system_id, 16)
  write_c_string(buf, "password", b.password, 9)
  write_c_string(buf, "system_type", b.system_type, 13)
  buf.write_byte(b.interface_version)
  buf.write_byte(b.addr_ton.to_byte())
  buf.write_byte(b.addr_npi.to_byte())
  write_c_string(buf, "address_range", b.address_range, 41)
}

///|
fn read_bind_request(r : ByteReader) -> BindRequest raise SmppError {
  let system_id = r.read_c_string("system_id", 16)
  let password = r.read_c_string("password", 9)
  let system_type = r.read_c_string("system_type", 13)
  let interface_version = r.read_u8()
  let addr_ton = Ton::from_byte(r.read_u8())
  let addr_npi = Npi::from_byte(r.read_u8())
  let address_range = r.read_c_string("address_range", 41)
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
fn read_tlvs(
  r : ByteReader,
  limits : DecodeLimits,
) -> Array[Tlv] raise SmppError {
  let tlvs : Array[Tlv] = []
  while r.remaining() > 0 {
    if tlvs.length() >= limits.max_tlv_count {
      raise TooManyTlvs(count=tlvs.length() + 1, max=limits.max_tlv_count)
    }
    let tag = r.read_u16_be()
    let len = r.read_u16_be().to_int()
    let value = r.read_bytes(len)
    tlvs.push({ tag, value, })
  }
  tlvs
}

///|
/// Decodes only the 16-byte SMPP PDU header from `data`.
pub fn decode_header(data : Bytes) -> PduHeader raise SmppError {
  if data.length() < 16 {
    raise TruncatedFrame(offset=0, needed=16, available=data.length())
  }
  let r = ByteReader::new(data, 0, 16)
  let command_length = r.read_u32_be()
  let command_id = CommandId::from_u32(r.read_u32_be())
  let command_status = CommandStatus::from_u32(r.read_u32_be())
  let sequence_number = r.read_u32_be()
  { command_length, command_id, command_status, sequence_number, }
}

///|
/// Encodes a `Pdu` into SMPP big-endian wire bytes (header + body + optional TLVs).
pub fn encode_pdu(pdu : Pdu) -> Bytes raise SmppError {
  let body_buf = Buffer(capacity=64)
  // Per SMPP v3.4 Section 4: response PDUs with non-zero command_status omit the body.
  let omit_body = pdu.command_id.is_response() && !pdu.command_status.is_ok()
  if !omit_body {
    match pdu.body {
      Empty => ()
      BindTransmitter(b) | BindReceiver(b) | BindTransceiver(b) =>
        write_bind_request(body_buf, b)
      BindTransmitterResp(b) | BindReceiverResp(b) | BindTransceiverResp(b) =>
        write_c_string(body_buf, "system_id", b.system_id, 16)
      Outbind(o) => {
        write_c_string(body_buf, "system_id", o.system_id, 16)
        write_c_string(body_buf, "password", o.password, 9)
      }
      SubmitSm(sm) | DeliverSm(sm) => write_short_message_body(body_buf, sm)
      SubmitSmResp(m) | DeliverSmResp(m) | DataSmResp(m) =>
        write_c_string(body_buf, "message_id", m.message_id, 65)
      SubmitMulti(sm) => {
        write_c_string(body_buf, "service_type", sm.service_type, 6)
        write_address(body_buf, "source_addr", sm.source_addr, 21)
        if sm.dest_addresses.length() > 255 {
          raise FieldTooLong(
            field="dest_addresses",
            length=sm.dest_addresses.length(),
            max=255,
          )
        }
        body_buf.write_byte(sm.dest_addresses.length().to_byte())
        for dest in sm.dest_addresses {
          match dest {
            Sme(addr) => {
              body_buf.write_byte(b'\x01')
              write_address(body_buf, "destination_addr", addr, 21)
            }
            DistributionList(name) => {
              body_buf.write_byte(b'\x02')
              write_c_string(body_buf, "dl_name", name, 21)
            }
          }
        }
        body_buf.write_byte(sm.esm_class)
        body_buf.write_byte(sm.protocol_id)
        body_buf.write_byte(sm.priority_flag)
        write_c_string(
          body_buf,
          "schedule_delivery_time",
          sm.schedule_delivery_time,
          17,
        )
        write_c_string(body_buf, "validity_period", sm.validity_period, 17)
        body_buf.write_byte(sm.registered_delivery)
        body_buf.write_byte(sm.replace_if_present_flag)
        body_buf.write_byte(sm.data_coding.to_byte())
        body_buf.write_byte(sm.sm_default_msg_id)
        if sm.short_message.length() > 254 {
          raise FieldTooLong(
            field="short_message",
            length=sm.short_message.length(),
            max=254,
          )
        }
        body_buf.write_byte(sm.short_message.length().to_byte())
        body_buf.write_bytesview(sm.short_message[:])
      }
      SubmitMultiResp(resp) => {
        write_c_string(body_buf, "message_id", resp.message_id, 65)
        if resp.unsuccess_smes.length() > 255 {
          raise FieldTooLong(
            field="unsuccess_smes",
            length=resp.unsuccess_smes.length(),
            max=255,
          )
        }
        body_buf.write_byte(resp.unsuccess_smes.length().to_byte())
        for u in resp.unsuccess_smes {
          write_address(body_buf, "destination_addr", u.dest_addr, 21)
          body_buf.write_uint_be(u.error_status_code.to_u32())
        }
      }
      QuerySm(q) => {
        write_c_string(body_buf, "message_id", q.message_id, 65)
        write_address(body_buf, "source_addr", q.source_addr, 21)
      }
      QuerySmResp(q) => {
        write_c_string(body_buf, "message_id", q.message_id, 65)
        write_c_string(body_buf, "final_date", q.final_date, 17)
        body_buf.write_byte(q.message_state)
        body_buf.write_byte(q.error_code)
      }
      CancelSm(c) => {
        write_c_string(body_buf, "service_type", c.service_type, 6)
        write_c_string(body_buf, "message_id", c.message_id, 65)
        write_address(body_buf, "source_addr", c.source_addr, 21)
        write_address(body_buf, "destination_addr", c.dest_addr, 21)
      }
      ReplaceSm(rep) => {
        write_c_string(body_buf, "message_id", rep.message_id, 65)
        write_address(body_buf, "source_addr", rep.source_addr, 21)
        write_c_string(
          body_buf,
          "schedule_delivery_time",
          rep.schedule_delivery_time,
          17,
        )
        write_c_string(body_buf, "validity_period", rep.validity_period, 17)
        body_buf.write_byte(rep.registered_delivery)
        body_buf.write_byte(rep.sm_default_msg_id)
        if rep.short_message.length() > 254 {
          raise FieldTooLong(
            field="short_message",
            length=rep.short_message.length(),
            max=254,
          )
        }
        body_buf.write_byte(rep.short_message.length().to_byte())
        body_buf.write_bytesview(rep.short_message[:])
      }
      DataSm(d) => {
        write_c_string(body_buf, "service_type", d.service_type, 6)
        write_address(body_buf, "source_addr", d.source_addr, 21)
        write_address(body_buf, "destination_addr", d.dest_addr, 21)
        body_buf.write_byte(d.esm_class)
        body_buf.write_byte(d.registered_delivery)
        body_buf.write_byte(d.data_coding.to_byte())
      }
      AlertNotification(a) => {
        write_address(body_buf, "source_addr", a.source_addr, 65)
        write_address(body_buf, "esme_addr", a.esme_addr, 65)
      }
      BroadcastSm(b) => {
        write_c_string(body_buf, "service_type", b.service_type, 6)
        write_address(body_buf, "source_addr", b.source_addr, 21)
        write_c_string(body_buf, "message_id", b.message_id, 65)
        body_buf.write_byte(b.priority_flag)
        write_c_string(
          body_buf,
          "schedule_delivery_time",
          b.schedule_delivery_time,
          17,
        )
        write_c_string(body_buf, "validity_period", b.validity_period, 17)
        body_buf.write_byte(b.replace_if_present_flag)
        body_buf.write_byte(b.data_coding.to_byte())
        body_buf.write_byte(b.sm_default_msg_id)
      }
      BroadcastSmResp(m) | QueryBroadcastSmResp(m) =>
        write_c_string(body_buf, "message_id", m.message_id, 65)
      QueryBroadcastSm(q) => {
        write_c_string(body_buf, "message_id", q.message_id, 65)
        write_address(body_buf, "source_addr", q.source_addr, 21)
      }
      CancelBroadcastSm(c) => {
        write_c_string(body_buf, "service_type", c.service_type, 6)
        write_c_string(body_buf, "message_id", c.message_id, 65)
        write_address(body_buf, "source_addr", c.source_addr, 21)
      }
      Raw(raw) => body_buf.write_bytesview(raw[:])
    }
    for tlv in pdu.tlvs {
      if tlv.value.length() > 65535 {
        raise FieldTooLong(
          field="tlv_value",
          length=tlv.value.length(),
          max=65535,
        )
      }
      body_buf.write_uint16_be(tlv.tag)
      body_buf.write_uint16_be(tlv.value.length().to_uint16())
      body_buf.write_bytesview(tlv.value[:])
    }
  }
  let body_bytes = body_buf.to_bytes()
  let total_len = (16 + body_bytes.length()).reinterpret_as_uint()
  let out = Buffer(capacity=16 + body_bytes.length())
  out.write_uint_be(total_len)
  out.write_uint_be(pdu.command_id.to_u32())
  out.write_uint_be(pdu.command_status.to_u32())
  out.write_uint_be(pdu.sequence_number)
  out.write_bytesview(body_bytes[:])
  out.to_bytes()
}

///|
/// Decodes a single SMPP PDU from wire bytes using default safety limits.
pub fn decode_pdu(data : Bytes) -> Pdu raise SmppError {
  decode_pdu_with_limits(data, DecodeLimits::default())
}

///|
/// Decodes a single SMPP PDU from wire bytes with caller-configured safety limits.
pub fn decode_pdu_with_limits(
  data : Bytes,
  limits : DecodeLimits,
) -> Pdu raise SmppError {
  let hdr = decode_header(data)
  let max_u32 = limits.max_pdu_length.reinterpret_as_uint()
  if hdr.command_length < 16U || hdr.command_length > max_u32 {
    raise InvalidCommandLength(length=hdr.command_length, min=16U, max=max_u32)
  }
  let frame_len = hdr.command_length.reinterpret_as_int()
  if data.length() < frame_len {
    raise TruncatedFrame(offset=0, needed=frame_len, available=data.length())
  }
  if data.length() > frame_len {
    raise TrailingBytes(offset=frame_len, remaining=data.length() - frame_len)
  }
  let r = ByteReader::new(data, 16, frame_len)
  // Per SMPP v3.4, a response with non-zero status typically has an empty body.
  if hdr.command_id.is_response() &&
    !hdr.command_status.is_ok() &&
    r.remaining() == 0 {
    return {
      command_id: hdr.command_id,
      command_status: hdr.command_status,
      sequence_number: hdr.sequence_number,
      body: Empty,
      tlvs: [],
    }
  }
  let mut parse_tlvs = true
  let body : PduBody = match hdr.command_id {
    GenericNack
    | Unbind
    | UnbindResp
    | EnquireLink
    | EnquireLinkResp
    | CancelSmResp
    | ReplaceSmResp
    | CancelBroadcastSmResp => {
      parse_tlvs = false
      if r.remaining() > 0 {
        raise TrailingBytes(offset=r.pos, remaining=r.remaining())
      }
      Empty
    }
    BindTransmitter => BindTransmitter(read_bind_request(r))
    BindReceiver => BindReceiver(read_bind_request(r))
    BindTransceiver => BindTransceiver(read_bind_request(r))
    BindTransmitterResp =>
      BindTransmitterResp({ system_id: r.read_c_string("system_id", 16), })
    BindReceiverResp =>
      BindReceiverResp({ system_id: r.read_c_string("system_id", 16), })
    BindTransceiverResp =>
      BindTransceiverResp({ system_id: r.read_c_string("system_id", 16), })
    Outbind => {
      let system_id = r.read_c_string("system_id", 16)
      let password = r.read_c_string("password", 9)
      parse_tlvs = false
      if r.remaining() > 0 {
        raise TrailingBytes(offset=r.pos, remaining=r.remaining())
      }
      Outbind({ system_id, password, })
    }
    SubmitSm => SubmitSm(read_short_message_body(r))
    SubmitSmResp =>
      SubmitSmResp({ message_id: r.read_c_string("message_id", 65), })
    DeliverSm => DeliverSm(read_short_message_body(r))
    DeliverSmResp =>
      DeliverSmResp({ message_id: r.read_c_string("message_id", 65), })
    SubmitMulti => {
      let service_type = r.read_c_string("service_type", 6)
      let source_addr = r.read_address("source_addr", 21)
      let num_dests = r.read_u8().to_int()
      if num_dests > limits.max_dest_addresses {
        raise FieldTooLong(
          field="number_of_dests",
          length=num_dests,
          max=limits.max_dest_addresses,
        )
      }
      let dest_addresses : Array[DestinationAddress] = []
      for _ in 0..<num_dests {
        let flag = r.read_u8()
        match flag {
          b'\x01' =>
            dest_addresses.push(Sme(r.read_address("destination_addr", 21)))
          b'\x02' =>
            dest_addresses.push(
              DistributionList(r.read_c_string("dl_name", 21)),
            )
          _ =>
            raise InvalidFieldValue(
              field="dest_flag",
              reason="expected 1 (SME) or 2 (Distribution List)",
            )
        }
      }
      let esm_class = r.read_u8()
      let protocol_id = r.read_u8()
      let priority_flag = r.read_u8()
      let schedule_delivery_time = r.read_c_string("schedule_delivery_time", 17)
      let validity_period = r.read_c_string("validity_period", 17)
      let registered_delivery = r.read_u8()
      let replace_if_present_flag = r.read_u8()
      let data_coding = DataCoding::from_byte(r.read_u8())
      let sm_default_msg_id = r.read_u8()
      let sm_length = r.read_u8().to_int()
      if sm_length > 254 {
        raise FieldTooLong(field="short_message", length=sm_length, max=254)
      }
      let short_message = r.read_bytes(sm_length)
      SubmitMulti({
        service_type,
        source_addr,
        dest_addresses,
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
      })
    }
    SubmitMultiResp => {
      let message_id = r.read_c_string("message_id", 65)
      let num_unsuccess = r.read_u8().to_int()
      let unsuccess_smes : Array[UnsuccessSme] = []
      for _ in 0..<num_unsuccess {
        let dest_addr = r.read_address("destination_addr", 21)
        let error_status_code = CommandStatus::from_u32(r.read_u32_be())
        unsuccess_smes.push({ dest_addr, error_status_code, })
      }
      SubmitMultiResp({ message_id, unsuccess_smes, })
    }
    QuerySm => {
      let message_id = r.read_c_string("message_id", 65)
      let source_addr = r.read_address("source_addr", 21)
      parse_tlvs = false
      if r.remaining() > 0 {
        raise TrailingBytes(offset=r.pos, remaining=r.remaining())
      }
      QuerySm({ message_id, source_addr, })
    }
    QuerySmResp => {
      let message_id = r.read_c_string("message_id", 65)
      let final_date = r.read_c_string("final_date", 17)
      let message_state = r.read_u8()
      let error_code = r.read_u8()
      parse_tlvs = false
      if r.remaining() > 0 {
        raise TrailingBytes(offset=r.pos, remaining=r.remaining())
      }
      QuerySmResp({ message_id, final_date, message_state, error_code, })
    }
    CancelSm => {
      let service_type = r.read_c_string("service_type", 6)
      let message_id = r.read_c_string("message_id", 65)
      let source_addr = r.read_address("source_addr", 21)
      let dest_addr = r.read_address("destination_addr", 21)
      parse_tlvs = false
      if r.remaining() > 0 {
        raise TrailingBytes(offset=r.pos, remaining=r.remaining())
      }
      CancelSm({ service_type, message_id, source_addr, dest_addr, })
    }
    ReplaceSm => {
      let message_id = r.read_c_string("message_id", 65)
      let source_addr = r.read_address("source_addr", 21)
      let schedule_delivery_time = r.read_c_string("schedule_delivery_time", 17)
      let validity_period = r.read_c_string("validity_period", 17)
      let registered_delivery = r.read_u8()
      let sm_default_msg_id = r.read_u8()
      let sm_length = r.read_u8().to_int()
      if sm_length > 254 {
        raise FieldTooLong(field="short_message", length=sm_length, max=254)
      }
      let short_message = r.read_bytes(sm_length)
      parse_tlvs = false
      if r.remaining() > 0 {
        raise TrailingBytes(offset=r.pos, remaining=r.remaining())
      }
      ReplaceSm({
        message_id,
        source_addr,
        schedule_delivery_time,
        validity_period,
        registered_delivery,
        sm_default_msg_id,
        short_message,
      })
    }
    DataSm => {
      let service_type = r.read_c_string("service_type", 6)
      let source_addr = r.read_address("source_addr", 21)
      let dest_addr = r.read_address("destination_addr", 21)
      let esm_class = r.read_u8()
      let registered_delivery = r.read_u8()
      let data_coding = DataCoding::from_byte(r.read_u8())
      DataSm({
        service_type,
        source_addr,
        dest_addr,
        esm_class,
        registered_delivery,
        data_coding,
      })
    }
    DataSmResp => DataSmResp({ message_id: r.read_c_string("message_id", 65), })
    AlertNotification => {
      let source_addr = r.read_address("source_addr", 65)
      let esme_addr = r.read_address("esme_addr", 65)
      AlertNotification({ source_addr, esme_addr, })
    }
    BroadcastSm => {
      let service_type = r.read_c_string("service_type", 6)
      let source_addr = r.read_address("source_addr", 21)
      let message_id = r.read_c_string("message_id", 65)
      let priority_flag = r.read_u8()
      let schedule_delivery_time = r.read_c_string("schedule_delivery_time", 17)
      let validity_period = r.read_c_string("validity_period", 17)
      let replace_if_present_flag = r.read_u8()
      let data_coding = DataCoding::from_byte(r.read_u8())
      let sm_default_msg_id = r.read_u8()
      BroadcastSm({
        service_type,
        source_addr,
        message_id,
        priority_flag,
        schedule_delivery_time,
        validity_period,
        replace_if_present_flag,
        data_coding,
        sm_default_msg_id,
      })
    }
    BroadcastSmResp =>
      BroadcastSmResp({ message_id: r.read_c_string("message_id", 65), })
    QueryBroadcastSm => {
      let message_id = r.read_c_string("message_id", 65)
      let source_addr = r.read_address("source_addr", 21)
      QueryBroadcastSm({ message_id, source_addr, })
    }
    QueryBroadcastSmResp =>
      QueryBroadcastSmResp({ message_id: r.read_c_string("message_id", 65), })
    CancelBroadcastSm => {
      let service_type = r.read_c_string("service_type", 6)
      let message_id = r.read_c_string("message_id", 65)
      let source_addr = r.read_address("source_addr", 21)
      CancelBroadcastSm({ service_type, message_id, source_addr, })
    }
    Unknown(_) => {
      parse_tlvs = false
      Raw(r.read_bytes(r.remaining()))
    }
  }
  let tlvs = if parse_tlvs { read_tlvs(r, limits) } else { [] }
  {
    command_id: hdr.command_id,
    command_status: hdr.command_status,
    sequence_number: hdr.sequence_number,
    body,
    tlvs,
  }
}
