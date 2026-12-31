///|
/// Sans-I/O TCP stream framing decoder for SMPP PDUs with amortized O(1) read-cursor
/// advancement to avoid quadratic front-copying on coalesced multi-PDU TCP bursts.
pub struct StreamDecoder {
  limits : DecodeLimits
  mut buf : Array[Byte]
  mut read_pos : Int32
  mut frames_decoded : UInt64
  mut bytes_consumed : UInt64
}

///|
pub fn StreamDecoder::new(
  limits~ : DecodeLimits = DecodeLimits::default(),
) -> StreamDecoder {
  { limits, buf: [], read_pos: 0, frames_decoded: 0UL, bytes_consumed: 0UL, }
}

///|
/// Number of currently buffered undecoded bytes.
pub fn StreamDecoder::buffered_len(self : StreamDecoder) -> Int32 {
  self.buf.length() - self.read_pos
}

///|
/// Total number of complete PDUs decoded since creation or last reset.
pub fn StreamDecoder::frames_decoded(self : StreamDecoder) -> UInt64 {
  self.frames_decoded
}

///|
/// Total number of wire bytes consumed into decoded frames.
pub fn StreamDecoder::bytes_consumed(self : StreamDecoder) -> UInt64 {
  self.bytes_consumed
}

///|
/// Clears any buffered bytes (for example after a fatal framing error or disconnect).
pub fn StreamDecoder::reset(self : StreamDecoder) -> Unit {
  self.buf = []
  self.read_pos = 0
}

///|
fn StreamDecoder::maybe_compact(self : StreamDecoder) -> Unit {
  let rem = self.buffered_len()
  if rem == 0 {
    self.buf = []
    self.read_pos = 0
  } else if self.read_pos >= 4096 || self.read_pos * 2 >= self.buf.length() {
    let next_buf : Array[Byte] = Array(capacity=rem)
    for i in self.read_pos..<self.buf.length() {
      next_buf.push(self.buf[i])
    }
    self.buf = next_buf
    self.read_pos = 0
  }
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
  let avail = self.buffered_len()
  if avail < 4 {
    return None
  }
  let p = self.read_pos
  let b0 = self.buf[p].to_uint()
  let b1 = self.buf[p + 1].to_uint()
  let b2 = self.buf[p + 2].to_uint()
  let b3 = self.buf[p + 3].to_uint()
  let cmd_len = (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
  let max_u32 = self.limits.max_pdu_length.reinterpret_as_uint()
  if cmd_len < 16U || cmd_len > max_u32 {
    self.reset()
    raise InvalidCommandLength(length=cmd_len, min=16U, max=max_u32)
  }
  let frame_len = cmd_len.reinterpret_as_int()
  if avail < frame_len {
    return None
  }
  let frame = Bytes::makei(frame_len, i => self.buf[p + i])
  self.read_pos = p + frame_len
  self.frames_decoded += 1UL
  self.bytes_consumed += frame_len.to_uint64()
  self.maybe_compact()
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
