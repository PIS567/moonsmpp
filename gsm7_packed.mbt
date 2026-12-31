///|
/// 3GPP TS 23.038 National Language Shift Table identifiers (UDH IEI 0x24 / 0x25).
#derive(Eq, Debug)
pub(all) enum NationalLanguage {
  Default
  Turkish
  Spanish
  Portuguese
  Other(Byte)
}

///|
pub fn NationalLanguage::to_byte(self : NationalLanguage) -> Byte {
  match self {
    Default => b'\x00'
    Turkish => b'\x01'
    Spanish => b'\x02'
    Portuguese => b'\x03'
    Other(b) => b
  }
}

///|
pub fn NationalLanguage::from_byte(b : Byte) -> NationalLanguage {
  match b {
    b'\x00' => Default
    b'\x01' => Turkish
    b'\x02' => Spanish
    b'\x03' => Portuguese
    _ => Other(b)
  }
}

///|
/// Computes the exact 3GPP TS 23.040 septet alignment fill-bit count (`0..=6`)
/// required immediately after a User Data Header of `udh_total_bytes` octets
/// (including the leading UDHL byte) before packed 7-bit GSM-7 payload begins.
pub fn udh_fill_bits(udh_total_bytes : Int32) -> Int32 {
  if udh_total_bytes <= 0 {
    return 0
  }
  let rem = udh_total_bytes * 8 % 7
  if rem == 0 {
    0
  } else {
    7 - rem
  }
}

///|
/// Packs 7-bit GSM-7 septets (values `0..=127`) into 3GPP TS 23.038 compressed
/// octets, supporting optional leading `fill_bits` (`0..=6`) for UDH alignment
/// and automatically applying the 3GPP trailing-CR (`0x0D`) rule when the final
/// 7 trailing bits would otherwise decode as a spurious `'@'` (`0x00`).
pub fn pack_gsm7_septets(
  septets : Bytes,
  fill_bits~ : Int32 = 0,
) -> Bytes raise SmppError {
  if fill_bits < 0 || fill_bits > 6 {
    raise InvalidFieldValue(
      field="fill_bits",
      reason="must be in 0..=6, got \{fill_bits}",
    )
  }
  for i in 0..<septets.length() {
    if septets[i].to_int() >= 128 {
      raise InvalidEncoding(
        encoding="GSM-7-Packed",
        reason="septet at index \{i} exceeds 0x7F",
      )
    }
  }
  let n = septets.length()
  if n == 0 && fill_bits == 0 {
    return b""
  }
  let total_bits = fill_bits + n * 7
  let out_len = (total_bits + 7) / 8
  let out : Array[Byte] = Array::make(out_len, b'\x00')
  let mut bit_pos = fill_bits
  for i in 0..<n {
    let septet = septets[i].to_int() & 0x7F
    let byte_idx = bit_pos / 8
    let bit_off = bit_pos % 8
    let low_part = (septet << bit_off) & 0xFF
    out[byte_idx] = (out[byte_idx].to_int() | low_part).to_byte()
    if bit_off > 1 {
      let high_part = septet >> (8 - bit_off)
      out[byte_idx + 1] = (out[byte_idx + 1].to_int() | high_part).to_byte()
    }
    bit_pos += 7
  }
  // 3GPP TS 23.038 Section 6.1.2.1.1: if exactly 7 padding bits remain in the
  // final octet, fill them with CR (0x0D) so a naive unpacker won't read '@'.
  let trailing_pad_bits = out_len * 8 - total_bits
  if trailing_pad_bits == 7 && out_len > 0 {
    out[out_len - 1] = (out[out_len - 1].to_int() | (0x0D << 1)).to_byte()
  }
  Bytes::from_array(out)
}

///|
/// Unpacks `septet_count` 7-bit GSM-7 septets from 3GPP TS 23.038 packed octets,
/// skipping `fill_bits` (`0..=6`) leading UDH alignment bits.
pub fn unpack_gsm7_septets(
  packed : Bytes,
  septet_count : Int32,
  fill_bits~ : Int32 = 0,
) -> Bytes raise SmppError {
  if fill_bits < 0 || fill_bits > 6 {
    raise InvalidFieldValue(
      field="fill_bits",
      reason="must be in 0..=6, got \{fill_bits}",
    )
  }
  if septet_count < 0 {
    raise InvalidFieldValue(
      field="septet_count",
      reason="must be >= 0, got \{septet_count}",
    )
  }
  let needed_bits = fill_bits + septet_count * 7
  let available_bits = packed.length() * 8
  if needed_bits > available_bits {
    raise TruncatedFrame(
      offset=0,
      needed=(needed_bits + 7) / 8,
      available=packed.length(),
    )
  }
  let out = Buffer(capacity=septet_count)
  let mut bit_pos = fill_bits
  for _ in 0..<septet_count {
    let byte_idx = bit_pos / 8
    let bit_off = bit_pos % 8
    let mut val = (packed[byte_idx].to_int() >> bit_off) & 0x7F
    if bit_off > 1 {
      let hi = packed[byte_idx + 1].to_int() << (8 - bit_off)
      val = (val | hi) & 0x7F
    }
    out.write_byte(val.to_byte())
    bit_pos += 7
  }
  out.to_bytes()
}

///|
/// Packs a Unicode string directly into 3GPP TS 23.038 7-bit packed bytes,
/// returning `(packed_bytes, septet_count)`.
pub fn encode_gsm7_packed(
  text : String,
  fill_bits~ : Int32 = 0,
) -> (Bytes, Int32) raise SmppError {
  let septets = encode_gsm7_unpacked(text)
  let packed = pack_gsm7_septets(septets, fill_bits~)
  (packed, septets.length())
}

///|
/// Decodes 3GPP TS 23.038 7-bit packed bytes (given `septet_count` and optional
/// `fill_bits`) back into a Unicode string.
pub fn decode_gsm7_packed(
  packed : Bytes,
  septet_count : Int32,
  fill_bits~ : Int32 = 0,
) -> String raise SmppError {
  let septets = unpack_gsm7_septets(packed, septet_count, fill_bits~)
  decode_gsm7_unpacked(septets)
}

///|
/// Packs a User Data Header together with a GSM-7 text body using exact
/// 3GPP TS 23.040 bit-alignment padding, returning `(combined_bytes, total_septets)`.
pub fn pack_gsm7_with_udh(
  udh : Bytes,
  text : String,
) -> (Bytes, Int32) raise SmppError {
  let fill = udh_fill_bits(udh.length())
  let (packed_body, text_septets) = encode_gsm7_packed(text, fill_bits=fill)
  let udh_septets = (udh.length() * 8 + fill) / 7
  (udh + packed_body, udh_septets + text_septets)
}

///|
/// Unpacks a UDH + packed GSM-7 payload (given `total_septets` covering UDH + text),
/// returning `(parsed_udh, decoded_text)`.
pub fn unpack_gsm7_with_udh(
  data : Bytes,
  total_septets : Int32,
) -> (ParsedUdh, String) raise SmppError {
  let udh = parse_udh(data)
  let udh_total_bytes = 1 + udh.udhl
  let fill = udh_fill_bits(udh_total_bytes)
  let udh_septets = (udh_total_bytes * 8 + fill) / 7
  let text_septets = total_septets - udh_septets
  if text_septets < 0 {
    raise InvalidEncoding(
      encoding="GSM-7-UDH",
      reason="total_septets (\{total_septets}) smaller than UDH septet width (\{udh_septets})",
    )
  }
  let text = decode_gsm7_packed(udh.payload, text_septets, fill_bits=fill)
  (udh, text)
}

///|
/// Looks up a National Language Single-Shift character (3GPP TS 23.038 Annex A.2).
pub fn national_single_shift_char(
  lang : NationalLanguage,
  code : Byte,
) -> Char? {
  match lang {
    Default => gsm7_ext_char(code)
    Turkish =>
      match code {
        b'\x47' => Some('Ğ')
        b'\x49' => Some('İ')
        b'\x53' => Some('Ş')
        b'\x63' => Some('ç')
        b'\x67' => Some('ğ')
        b'\x69' => Some('ı')
        b'\x73' => Some('ş')
        _ => gsm7_ext_char(code)
      }
    Spanish =>
      match code {
        b'\x09' => Some('ç')
        b'\x41' => Some('Á')
        b'\x49' => Some('Í')
        b'\x4F' => Some('Ó')
        b'\x55' => Some('Ú')
        b'\x61' => Some('á')
        b'\x69' => Some('í')
        b'\x6F' => Some('ó')
        b'\x75' => Some('ú')
        _ => gsm7_ext_char(code)
      }
    Portuguese =>
      match code {
        b'\x05' => Some('ê')
        b'\x09' => Some('ç')
        b'\x0B' => Some('Ô')
        b'\x0C' => Some('ô')
        b'\x0E' => Some('Á')
        b'\x0F' => Some('á')
        b'\x12' => Some('Φ')
        b'\x13' => Some('Γ')
        b'\x15' => Some('Ω')
        b'\x16' => Some('Π')
        b'\x17' => Some('Ψ')
        b'\x18' => Some('Σ')
        b'\x19' => Some('Θ')
        b'\x1F' => Some('Ê')
        b'\x41' => Some('À')
        b'\x49' => Some('Í')
        b'\x4F' => Some('Ó')
        b'\x55' => Some('Ú')
        b'\x5B' => Some('Ã')
        b'\x5C' => Some('Õ')
        b'\x61' => Some('Â')
        b'\x69' => Some('í')
        b'\x6F' => Some('ó')
        b'\x75' => Some('ú')
        b'\x7B' => Some('ã')
        b'\x7C' => Some('õ')
        b'\x7F' => Some('â')
        _ => gsm7_ext_char(code)
      }
    Other(_) => gsm7_ext_char(code)
  }
}

///|
fn national_single_shift_code(lang : NationalLanguage, ch : Char) -> Byte? {
  match lang {
    Default => gsm7_ext_code(ch)
    Turkish =>
      match ch {
        'Ğ' => Some(b'\x47')
        'İ' => Some(b'\x49')
        'Ş' => Some(b'\x53')
        'ç' => Some(b'\x63')
        'ğ' => Some(b'\x67')
        'ı' => Some(b'\x69')
        'ş' => Some(b'\x73')
        _ => gsm7_ext_code(ch)
      }
    Spanish =>
      match ch {
        'ç' => Some(b'\x09')
        'Á' => Some(b'\x41')
        'Í' => Some(b'\x49')
        'Ó' => Some(b'\x4F')
        'Ú' => Some(b'\x55')
        'á' => Some(b'\x61')
        'í' => Some(b'\x69')
        'ó' => Some(b'\x6F')
        'ú' => Some(b'\x75')
        _ => gsm7_ext_code(ch)
      }
    Portuguese =>
      match ch {
        'ê' => Some(b'\x05')
        'ç' => Some(b'\x09')
        'Ô' => Some(b'\x0B')
        'ô' => Some(b'\x0C')
        'Á' => Some(b'\x0E')
        'á' => Some(b'\x0F')
        'Ê' => Some(b'\x1F')
        'À' => Some(b'\x41')
        'Í' => Some(b'\x49')
        'Ó' => Some(b'\x4F')
        'Ú' => Some(b'\x55')
        'Ã' => Some(b'\x5B')
        'Õ' => Some(b'\x5C')
        'Â' => Some(b'\x61')
        'í' => Some(b'\x69')
        'ó' => Some(b'\x6F')
        'ú' => Some(b'\x75')
        'ã' => Some(b'\x7B')
        'õ' => Some(b'\x7C')
        'â' => Some(b'\x7F')
        _ => gsm7_ext_code(ch)
      }
    Other(_) => gsm7_ext_code(ch)
  }
}

///|
/// Encodes `text` into unpacked GSM-7 septets using a 3GPP National Language Single-Shift table.
pub fn encode_gsm7_national(
  text : String,
  single_shift : NationalLanguage,
) -> Bytes raise SmppError {
  let buf = Buffer(capacity=text.length())
  for ch in text {
    match gsm7_basic_index(ch) {
      Some(b) => buf.write_byte(b)
      None =>
        match national_single_shift_code(single_shift, ch) {
          Some(ext) => {
            buf.write_byte(b'\x1B')
            buf.write_byte(ext)
          }
          None => raise UnsupportedCharacter(ch~, encoding="GSM-7-National")
        }
    }
  }
  buf.to_bytes()
}

///|
/// Decodes unpacked GSM-7 septets using a 3GPP National Language Single-Shift table.
pub fn decode_gsm7_national(
  data : Bytes,
  single_shift : NationalLanguage,
) -> String raise SmppError {
  let sb = StringBuilder()
  let mut i = 0
  while i < data.length() {
    let b = data[i]
    let v = b.to_int()
    if v >= 128 {
      raise InvalidEncoding(
        encoding="GSM-7-National",
        reason="byte >= 0x80 at offset \{i}",
      )
    }
    if b == b'\x1B' {
      if i + 1 >= data.length() {
        raise InvalidEncoding(
          encoding="GSM-7-National",
          reason="dangling 0x1B escape at end of payload",
        )
      }
      match national_single_shift_char(single_shift, data[i + 1]) {
        Some(ch) => sb.write_char(ch)
        None =>
          raise InvalidEncoding(
            encoding="GSM-7-National",
            reason="unknown shift code at offset \{i + 1}",
          )
      }
      i += 2
    } else {
      sb.write_char(gsm7_basic[v])
      i += 1
    }
  }
  sb.to_string()
}

///|
/// Typed 3GPP TS 23.040 User Data Header Information Elements.
#derive(Eq, Debug)
pub(all) enum UdhTypedElement {
  Concat(ConcatInfo)
  Port8Bit(dest_port~ : Byte, src_port~ : Byte)
  Port16Bit(dest_port~ : UInt16, src_port~ : UInt16)
  SpecialMessageIndication(store~ : Bool, indicator_type~ : Byte, count~ : Byte)
  NationalSingleShift(NationalLanguage)
  NationalLockingShift(NationalLanguage)
  Raw(iei~ : Byte, data~ : Bytes)
}

///|
/// Decodes all raw UDH Information Elements in `udh` into strongly typed `UdhTypedElement`s.
pub fn decode_udh_elements(udh : ParsedUdh) -> Array[UdhTypedElement] {
  let out : Array[UdhTypedElement] = Array(capacity=udh.elements.length())
  for el in udh.elements {
    let d = el.data
    match el.iei {
      b'\x00' =>
        if d.length() == 3 {
          out.push(
            Concat({
              ref_num: d[0].to_int().to_uint16(),
              total_parts: d[1].to_int(),
              part_num: d[2].to_int(),
              is_16bit_ref: false,
            }),
          )
        } else {
          out.push(Raw(iei=el.iei, data=d))
        }
      b'\x08' =>
        if d.length() == 4 {
          let ref_num = ((d[0].to_int() << 8) | d[1].to_int()).to_uint16()
          out.push(
            Concat({
              ref_num,
              total_parts: d[2].to_int(),
              part_num: d[3].to_int(),
              is_16bit_ref: true,
            }),
          )
        } else {
          out.push(Raw(iei=el.iei, data=d))
        }
      b'\x01' =>
        if d.length() == 2 {
          let ind = d[0].to_int()
          out.push(
            SpecialMessageIndication(
              store=(ind & 0x80) != 0,
              indicator_type=(ind & 0x7F).to_byte(),
              count=d[1],
            ),
          )
        } else {
          out.push(Raw(iei=el.iei, data=d))
        }
      b'\x04' =>
        if d.length() == 2 {
          out.push(Port8Bit(dest_port=d[0], src_port=d[1]))
        } else {
          out.push(Raw(iei=el.iei, data=d))
        }
      b'\x05' =>
        if d.length() == 4 {
          let dp = ((d[0].to_int() << 8) | d[1].to_int()).to_uint16()
          let sp = ((d[2].to_int() << 8) | d[3].to_int()).to_uint16()
          out.push(Port16Bit(dest_port=dp, src_port=sp))
        } else {
          out.push(Raw(iei=el.iei, data=d))
        }
      b'\x24' =>
        if d.length() == 1 {
          out.push(NationalSingleShift(NationalLanguage::from_byte(d[0])))
        } else {
          out.push(Raw(iei=el.iei, data=d))
        }
      b'\x25' =>
        if d.length() == 1 {
          out.push(NationalLockingShift(NationalLanguage::from_byte(d[0])))
        } else {
          out.push(Raw(iei=el.iei, data=d))
        }
      _ => out.push(Raw(iei=el.iei, data=d))
    }
  }
  out
}

///|
/// Encodes a list of typed UDH elements into a complete UDH byte header (with leading UDHL).
pub fn encode_udh_elements(
  elements : Array[UdhTypedElement],
) -> Bytes raise SmppError {
  let body = Buffer(capacity=16)
  for el in elements {
    match el {
      Concat(info) => {
        let single = encode_concat_udh(info)
        body.write_bytesview(single[1:])
      }
      Port8Bit(dest_port~, src_port~) => {
        body.write_byte(b'\x04')
        body.write_byte(b'\x02')
        body.write_byte(dest_port)
        body.write_byte(src_port)
      }
      Port16Bit(dest_port~, src_port~) => {
        body.write_byte(b'\x05')
        body.write_byte(b'\x04')
        body.write_uint16_be(dest_port)
        body.write_uint16_be(src_port)
      }
      SpecialMessageIndication(store~, indicator_type~, count~) => {
        body.write_byte(b'\x01')
        body.write_byte(b'\x02')
        let flag = if store {
          indicator_type.to_int() | 0x80
        } else {
          indicator_type.to_int() & 0x7F
        }
        body.write_byte(flag.to_byte())
        body.write_byte(count)
      }
      NationalSingleShift(lang) => {
        body.write_byte(b'\x24')
        body.write_byte(b'\x01')
        body.write_byte(lang.to_byte())
      }
      NationalLockingShift(lang) => {
        body.write_byte(b'\x25')
        body.write_byte(b'\x01')
        body.write_byte(lang.to_byte())
      }
      Raw(iei~, data~) => {
        if data.length() > 255 {
          raise FieldTooLong(field="udh_ie", length=data.length(), max=255)
        }
        body.write_byte(iei)
        body.write_byte(data.length().to_byte())
        body.write_bytesview(data[:])
      }
    }
  }
  let content = body.to_bytes()
  if content.length() > 255 {
    raise FieldTooLong(field="udhl", length=content.length(), max=255)
  }
  let out = Buffer(capacity=1 + content.length())
  out.write_byte(content.length().to_byte())
  out.write_bytesview(content[:])
  out.to_bytes()
}
