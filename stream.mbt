///|
/// Sans-I/O TCP stream framing decoder for SMPP PDUs.
///
/// Accumulates arbitrary byte chunks (including 1-byte fragments or coalesced
/// multi-PDU reads) and yields decoded `Pdu` values while enforcing `DecodeLimits`.
pub struct StreamDecoder {
  limits : DecodeLimits
  mut buf : Array[Byte]
}

///|
pub fn StreamDecoder::new(
  limits~ : DecodeLimits = DecodeLimits::default(),
) -> StreamDecoder {
  { limits, buf: [], }
}

///|
/// Number of currently buffered undecoded bytes.
pub fn StreamDecoder::buffered_len(self : StreamDecoder) -> Int32 {
  self.buf.length()
}

///|
/// Clears any buffered bytes (for example after a fatal framing error or disconnect).
pub fn StreamDecoder::reset(self : StreamDecoder) -> Unit {
  self.buf = []
}

///|
/// Appends `chunk` to the internal framing buffer.
pub fn StreamDecoder::push(self : StreamDecoder, chunk : Bytes) -> Unit {
  for i in 0..<chunk.length() {
    self.buf.push(chunk[i])
  }
}

///|
/// Attempts to decode the next complete SMPP PDU from the buffer.
///
/// Returns `None` if more bytes are needed. Raises `SmppError` (and resets the
/// framing buffer on invalid `command_length`) if a malformed frame is detected.
pub fn StreamDecoder::next_pdu(self : StreamDecoder) -> Pdu? raise SmppError {
  if self.buf.length() < 4 {
    return None
  }
  let b0 = self.buf[0].to_uint()
  let b1 = self.buf[1].to_uint()
  let b2 = self.buf[2].to_uint()
  let b3 = self.buf[3].to_uint()
  let cmd_len = (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
  let max_u32 = self.limits.max_pdu_length.reinterpret_as_uint()
  if cmd_len < 16U || cmd_len > max_u32 {
    self.reset()
    raise InvalidCommandLength(length=cmd_len, min=16U, max=max_u32)
  }
  let frame_len = cmd_len.reinterpret_as_int()
  if self.buf.length() < frame_len {
    return None
  }
  let frame = Bytes::makei(frame_len, i => self.buf[i])
  let rem = self.buf.length() - frame_len
  let next_buf : Array[Byte] = Array(capacity=rem)
  for i in frame_len..<self.buf.length() {
    next_buf.push(self.buf[i])
  }
  self.buf = next_buf
  Some(decode_pdu_with_limits(frame, self.limits))
}

///|
/// Feeds `chunk` and drains all complete PDUs currently available in the buffer.
pub fn StreamDecoder::feed(
  self : StreamDecoder,
  chunk : Bytes,
) -> Array[Pdu] raise SmppError {
  self.push(chunk)
  let out : Array[Pdu] = []
  for ;; {
    match self.next_pdu() {
      Some(pdu) => out.push(pdu)
      None => break
    }
  }
  out
}
