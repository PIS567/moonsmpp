///|
/// 3GPP TS 23.038 GSM 7-bit default alphabet (128 code points, indices 0x00..0x7F).
let gsm7_basic : FixedArray[Char] = [
  '@', '£', '$', '¥', 'è', 'é', 'ù', 'ì', 'ò', 'Ç', '\n', 'Ø', 'ø', '\r',
  'Å', 'å', 'Δ', '_', 'Φ', 'Γ', 'Λ', 'Ω', 'Π', 'Ψ', 'Σ', 'Θ', 'Ξ', '\u001b',
  'Æ', 'æ', 'ß', 'É', ' ', '!', '"', '#', '¤', '%', '&', '\'', '(', ')', '*',
  '+', ',', '-', '.', '/', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', ':',
  ';', '<', '=', '>', '?', '¡', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J',
  'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z',
  'Ä', 'Ö', 'Ñ', 'Ü', '§', '¿', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i',
  'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y',
  'z', 'ä', 'ö', 'ñ', 'ü', 'à',
]

///|
fn gsm7_ext_code(ch : Char) -> Byte? {
  match ch {
    '\u000c' => Some(b'\x0A')
    '^' => Some(b'\x14')
    '{' => Some(b'\x28')
    '}' => Some(b'\x29')
    '\\' => Some(b'\x2F')
    '[' => Some(b'\x3C')
    '~' => Some(b'\x3D')
    ']' => Some(b'\x3E')
    '|' => Some(b'\x40')
    '€' => Some(b'\x65')
    _ => None
  }
}

///|
fn gsm7_ext_char(code : Byte) -> Char? {
  match code {
    b'\x0A' => Some('\u000c')
    b'\x14' => Some('^')
    b'\x28' => Some('{')
    b'\x29' => Some('}')
    b'\x2F' => Some('\\')
    b'\x3C' => Some('[')
    b'\x3D' => Some('~')
    b'\x3E' => Some(']')
    b'\x40' => Some('|')
    b'\x65' => Some('€')
    _ => None
  }
}

///|
fn gsm7_basic_index(ch : Char) -> Byte? {
  if ch == '\u001b' {
    return None
  }
  for i in 0..<128 {
    if gsm7_basic[i] == ch {
      return Some(i.to_byte())
    }
  }
  None
}

///|
/// Returns true if every character in `text` is representable in 3GPP TS 23.038 GSM-7
/// (including the 0x1B extension table).
pub fn can_encode_gsm7(text : String) -> Bool {
  for ch in text {
    if gsm7_basic_index(ch) is None && gsm7_ext_code(ch) is None {
      return false
    }
  }
  true
}

///|
/// Returns the exact number of GSM-7 septets needed to represent `text`
/// (extension characters count as 2 septets), or `None` if unrepresentable.
pub fn gsm7_septet_count(text : String) -> Int32? {
  let mut count = 0
  for ch in text {
    if gsm7_basic_index(ch) is Some(_) {
      count += 1
    } else if gsm7_ext_code(ch) is Some(_) {
      count += 2
    } else {
      return None
    }
  }
  Some(count)
}

///|
/// Encodes `text` into unpacked SMPP GSM 03.38 octets (1 septet per octet,
/// with `0x1B` escape prefix for extension characters), as used in SMPP `short_message`
/// when `data_coding == SmscDefault (0x00)`.
pub fn encode_gsm7_unpacked(text : String) -> Bytes raise SmppError {
  let buf = Buffer(capacity=text.length())
  for ch in text {
    match gsm7_basic_index(ch) {
      Some(b) => buf.write_byte(b)
      None =>
        match gsm7_ext_code(ch) {
          Some(ext) => {
            buf.write_byte(b'\x1B')
            buf.write_byte(ext)
          }
          None => raise UnsupportedCharacter(ch~, encoding="GSM-7")
        }
    }
  }
  buf.to_bytes()
}

///|
/// Decodes unpacked SMPP GSM 03.38 octets back into a Unicode `String`.
pub fn decode_gsm7_unpacked(data : Bytes) -> String raise SmppError {
  let sb = StringBuilder()
  let mut i = 0
  while i < data.length() {
    let b = data[i]
    let v = b.to_int()
    if v >= 128 {
      raise InvalidEncoding(
        encoding="GSM-7",
        reason="byte >= 0x80 at offset \{i}",
      )
    }
    if b == b'\x1B' {
      if i + 1 >= data.length() {
        raise InvalidEncoding(
          encoding="GSM-7",
          reason="dangling 0x1B escape at end of payload",
        )
      }
      let next_b = data[i + 1]
      match gsm7_ext_char(next_b) {
        Some(ch) => sb.write_char(ch)
        None =>
          raise InvalidEncoding(
            encoding="GSM-7",
            reason="unknown GSM-7 extension code at offset \{i + 1}",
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
/// Encodes `text` as ISO-8859-1 (Latin-1) octets (`data_coding == Latin1 (0x03)`).
pub fn encode_latin1(text : String) -> Bytes raise SmppError {
  let buf = Buffer(capacity=text.length())
  for ch in text {
    let cp = ch.to_int()
    if cp > 0xFF {
      raise UnsupportedCharacter(ch~, encoding="Latin-1")
    }
    buf.write_byte(cp.to_byte())
  }
  buf.to_bytes()
}

///|
/// Decodes ISO-8859-1 (Latin-1) octets into a `String`.
pub fn decode_latin1(data : Bytes) -> String {
  let sb = StringBuilder()
  for i in 0..<data.length() {
    sb.write_char(data[i].to_int().unsafe_to_char())
  }
  sb.to_string()
}

///|
/// Encodes `text` into big-endian UTF-16 / UCS-2 bytes (`data_coding == Ucs2 (0x08)`).
/// Handles BMP characters (2 bytes) as well as supplementary characters via UTF-16BE surrogate pairs (4 bytes).
pub fn encode_ucs2(text : String) -> Bytes {
  let buf = Buffer(capacity=text.length() * 2)
  buf.write_string_utf16be(text)
  buf.to_bytes()
}

///|
/// Decodes big-endian UTF-16 / UCS-2 bytes into a Unicode `String`.
pub fn decode_ucs2(data : Bytes) -> String raise SmppError {
  if data.length() % 2 != 0 {
    raise InvalidEncoding(
      encoding="UCS-2",
      reason="odd byte length (\{data.length()})",
    )
  }
  let sb = StringBuilder()
  let mut i = 0
  while i < data.length() {
    let unit = (data[i].to_int() << 8) | data[i + 1].to_int()
    if unit >= 0xD800 && unit <= 0xDBFF {
      if i + 3 >= data.length() {
        raise InvalidEncoding(
          encoding="UCS-2",
          reason="unpaired high surrogate at byte offset \{i}",
        )
      }
      let low = (data[i + 2].to_int() << 8) | data[i + 3].to_int()
      if low < 0xDC00 || low > 0xDFFF {
        raise InvalidEncoding(
          encoding="UCS-2",
          reason="invalid low surrogate at byte offset \{i + 2}",
        )
      }
      let cp = 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00)
      sb.write_char(cp.unsafe_to_char())
      i += 4
    } else if unit >= 0xDC00 && unit <= 0xDFFF {
      raise InvalidEncoding(
        encoding="UCS-2",
        reason="unexpected low surrogate at byte offset \{i}",
      )
    } else {
      sb.write_char(unit.unsafe_to_char())
      i += 2
    }
  }
  sb.to_string()
}

///|
/// Automatically picks the most compact standard `DataCoding` for `text`:
/// `SmscDefault` (GSM-7) if representable, otherwise `Ucs2` (UTF-16BE).
pub fn choose_data_coding(text : String) -> DataCoding {
  if can_encode_gsm7(text) {
    SmscDefault
  } else {
    Ucs2
  }
}

///|
/// Encodes `text` using the given `DataCoding`.
pub fn encode_text(text : String, coding : DataCoding) -> Bytes raise SmppError {
  match coding {
    SmscDefault | Ia5Ascii => encode_gsm7_unpacked(text)
    Latin1 => encode_latin1(text)
    Ucs2 => encode_ucs2(text)
    _ =>
      raise InvalidEncoding(
        encoding="DataCoding",
        reason="unsupported text DataCoding for encode_text",
      )
  }
}

///|
/// Decodes `payload` according to `coding`.
pub fn decode_text(
  payload : Bytes,
  coding : DataCoding,
) -> String raise SmppError {
  match coding {
    SmscDefault | Ia5Ascii => decode_gsm7_unpacked(payload)
    Latin1 => decode_latin1(payload)
    Ucs2 => decode_ucs2(payload)
    _ =>
      raise InvalidEncoding(
        encoding="DataCoding",
        reason="unsupported text DataCoding for decode_text",
      )
  }
}
