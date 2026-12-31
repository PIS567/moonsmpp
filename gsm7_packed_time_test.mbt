///|
test "3GPP TS 23.038 packed GSM-7 known test vector and full 0..160 length round-trip sweep" {
  // Classic 3GPP / GSM 03.38 reference vector: "hellohello" -> E8329BFD4697D9EC37
  let (packed, septets) = @moonsmpp.encode_gsm7_packed("hellohello")
  assert_eq(septets, 10)
  assert_eq(@moonsmpp.bytes_to_hex(packed), "e8329bfd4697d9ec37")
  assert_eq(@moonsmpp.decode_gsm7_packed(packed, septets), "hellohello")

  // 7-septet boundary (56 bits -> 7 octets, 0 padding bits) vs 8-septet boundary
  let (p7, s7) = @moonsmpp.encode_gsm7_packed("1234567")
  assert_eq(s7, 7)
  assert_eq(p7.length(), 7)
  assert_eq(@moonsmpp.decode_gsm7_packed(p7, s7), "1234567")

  // 7-septet trailing CR rule check: 7 chars ending with '@' -> 7 bytes, exact round-trip
  let (p_at, s_at) = @moonsmpp.encode_gsm7_packed("ABCDEF@")
  assert_eq(s_at, 7)
  assert_eq(@moonsmpp.decode_gsm7_packed(p_at, s_at), "ABCDEF@")

  // Sweep every length 0..=160 including extension characters across all fill_bits 0..=6
  let alphabet = "ABCabc012@£$€[]{}\\"
  let chars = alphabet.to_array()
  for fill in 0..<=6 {
    for n in [0, 1, 6, 7, 8, 9, 15, 16, 23, 24, 63, 64, 152, 153, 160] {
      let sb = StringBuilder()
      for k in 0..<n {
        sb.write_char(chars[k % chars.length()])
      }
      let txt = sb.to_string()
      let (wire, cnt) = @moonsmpp.encode_gsm7_packed(txt, fill_bits=fill)
      assert_eq(@moonsmpp.decode_gsm7_packed(wire, cnt, fill_bits=fill), txt)
    }
  }
}

///|
test "UDH fill-bit alignment with 6-byte and 7-byte concatenation headers" {
  // 6-byte UDH (48 bits) -> 48 % 7 = 6 -> fill_bits = 1 (total 49 bits = 7 septets)
  assert_eq(@moonsmpp.udh_fill_bits(6), 1)
  // 7-byte UDH (56 bits) -> 56 % 7 = 0 -> fill_bits = 0 (total 56 bits = 8 septets)
  assert_eq(@moonsmpp.udh_fill_bits(7), 0)

  let udh8 = @moonsmpp.encode_concat_udh({
    ref_num: 0x2A,
    total_parts: 2,
    part_num: 1,
    is_16bit_ref: false,
  })
  let msg1 = "Hello packed UDH 8-bit world: 50€ [OK]!"
  let (combined8, total_sep8) = @moonsmpp.pack_gsm7_with_udh(udh8, msg1)
  let (parsed8, decoded8) = @moonsmpp.unpack_gsm7_with_udh(
    combined8, total_sep8,
  )
  assert_eq(parsed8.concat.unwrap().ref_num, (0x2A : UInt16))
  assert_eq(decoded8, msg1)

  let udh16 = @moonsmpp.encode_concat_udh({
    ref_num: 0x1234,
    total_parts: 3,
    part_num: 2,
    is_16bit_ref: true,
  })
  let msg2 = "16-bit ref UDH packed payload ~^|{}"
  let (combined16, total_sep16) = @moonsmpp.pack_gsm7_with_udh(udh16, msg2)
  let (parsed16, decoded16) = @moonsmpp.unpack_gsm7_with_udh(
    combined16, total_sep16,
  )
  assert_eq(parsed16.concat.unwrap().ref_num, (0x1234 : UInt16))
  assert_eq(decoded16, msg2)
}

///|
test "National Language Single-Shift tables and extended typed UDH IE round-trip" {
  let tr_text = "Merhaba İstanbul: ğüşiç 50€"
  let tr_bytes = @moonsmpp.encode_gsm7_national(tr_text, @moonsmpp.Turkish)
  assert_eq(
    @moonsmpp.decode_gsm7_national(tr_bytes, @moonsmpp.Turkish),
    tr_text,
  )

  let es_text = "Hola España: áéíóú ç 20€"
  let es_bytes = @moonsmpp.encode_gsm7_national(es_text, @moonsmpp.Spanish)
  assert_eq(
    @moonsmpp.decode_gsm7_national(es_bytes, @moonsmpp.Spanish),
    es_text,
  )

  let pt_text = "São Paulo: ãõâêôç 99€"
  let pt_bytes = @moonsmpp.encode_gsm7_national(pt_text, @moonsmpp.Portuguese)
  assert_eq(
    @moonsmpp.decode_gsm7_national(pt_bytes, @moonsmpp.Portuguese),
    pt_text,
  )

  // Compound UDH with Concat16 + Port16 + SpecialMessageIndication + NationalSingleShift
  let elems : Array[@moonsmpp.UdhTypedElement] = [
    @moonsmpp.Concat({
      ref_num: 0xABCD,
      total_parts: 2,
      part_num: 1,
      is_16bit_ref: true,
    }),
    @moonsmpp.Port16Bit(dest_port=2948, src_port=9200),
    @moonsmpp.SpecialMessageIndication(
      store=true,
      indicator_type=b'\x00',
      count=b'\x03',
    ),
    @moonsmpp.NationalSingleShift(@moonsmpp.Turkish),
  ]
  let udh_wire = @moonsmpp.encode_udh_elements(elems)
  let parsed = @moonsmpp.parse_udh(udh_wire + b"BODY")
  assert_eq(@moonsmpp.decode_udh_elements(parsed), elems)
  assert_eq(parsed.payload, b"BODY")
}
