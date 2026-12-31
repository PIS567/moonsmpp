///|
test "SMPP v5.0 cell broadcast PDUs round-trip with broadcast TLVs" {
  let bcast = @moonsmpp.Pdu::new(
    @moonsmpp.BroadcastSm,
    301U,
    @moonsmpp.BroadcastSm({
      service_type: "CBS",
      source_addr: @moonsmpp.Address::alphanumeric("AlertCN"),
      message_id: "cb-2026-001",
      priority_flag: b'\x03',
      schedule_delivery_time: "261231160000032+",
      validity_period: "000000020000000R",
      replace_if_present_flag: b'\x00',
      data_coding: @moonsmpp.Ucs2,
      sm_default_msg_id: b'\x00',
    }),
    tlvs=[
      @moonsmpp.Tlv::new(
        @moonsmpp.TAG_BROADCAST_AREA_IDENTIFIER,
        b"\x00\x01\x02",
      ),
      @moonsmpp.Tlv::new(@moonsmpp.TAG_BROADCAST_CONTENT_TYPE, b"\x00\x00\x01"),
      @moonsmpp.Tlv::uint16(@moonsmpp.TAG_BROADCAST_REP_NUM, 3),
      @moonsmpp.Tlv::new(
        @moonsmpp.TAG_BROADCAST_FREQUENCY_INTERVAL,
        b"\x08\x00\x3c",
      ),
      @moonsmpp.Tlv::message_payload(
        @moonsmpp.encode_ucs2("台风红色预警：请勿外出"),
      ),
    ],
  )
  let wire = @moonsmpp.encode_pdu(bcast)
  let decoded = @moonsmpp.decode_pdu(wire)
  assert_eq(decoded, bcast)
  assert_eq(
    decoded.effective_payload(),
    @moonsmpp.encode_ucs2("台风红色预警：请勿外出"),
  )

  let bcast_resp = @moonsmpp.Pdu::new(
    @moonsmpp.BroadcastSmResp,
    301U,
    @moonsmpp.BroadcastSmResp({ message_id: "cb-2026-001", }),
    tlvs=[@moonsmpp.Tlv::uint8(@moonsmpp.TAG_BROADCAST_AREA_SUCCESS, b'\x64')],
  )
  assert_eq(@moonsmpp.decode_pdu(@moonsmpp.encode_pdu(bcast_resp)), bcast_resp)

  let q_bcast = @moonsmpp.Pdu::new(
    @moonsmpp.QueryBroadcastSm,
    302U,
    @moonsmpp.QueryBroadcastSm({
      message_id: "cb-2026-001",
      source_addr: @moonsmpp.Address::alphanumeric("AlertCN"),
    }),
  )
  assert_eq(@moonsmpp.decode_pdu(@moonsmpp.encode_pdu(q_bcast)), q_bcast)

  let q_bcast_resp = @moonsmpp.Pdu::new(
    @moonsmpp.QueryBroadcastSmResp,
    302U,
    @moonsmpp.QueryBroadcastSmResp({ message_id: "cb-2026-001", }),
    tlvs=[
      @moonsmpp.Tlv::message_state(b'\x02'),
      @moonsmpp.Tlv::uint8(@moonsmpp.TAG_BROADCAST_AREA_SUCCESS, b'\x5a'),
    ],
  )
  assert_eq(
    @moonsmpp.decode_pdu(@moonsmpp.encode_pdu(q_bcast_resp)),
    q_bcast_resp,
  )

  let c_bcast = @moonsmpp.Pdu::new(
    @moonsmpp.CancelBroadcastSm,
    303U,
    @moonsmpp.CancelBroadcastSm({
      service_type: "CBS",
      message_id: "cb-2026-001",
      source_addr: @moonsmpp.Address::alphanumeric("AlertCN"),
    }),
  )
  assert_eq(@moonsmpp.decode_pdu(@moonsmpp.encode_pdu(c_bcast)), c_bcast)

  let c_bcast_resp = @moonsmpp.Pdu::new(
    @moonsmpp.CancelBroadcastSmResp,
    303U,
    @moonsmpp.Empty,
  )
  assert_eq(
    @moonsmpp.decode_pdu(@moonsmpp.encode_pdu(c_bcast_resp)),
    c_bcast_resp,
  )
}

///|
test "TLV schema validation catches invalid lengths, out-of-range values, missing NUL, and decodes human labels" {
  // Valid standard TLVs
  assert_eq(
    @moonsmpp.validate_tlv(@moonsmpp.Tlv::sc_interface_version(b'\x50')),
    None,
  )
  assert_eq(
    @moonsmpp.decode_tlv_human(@moonsmpp.Tlv::sc_interface_version(b'\x50')),
    "SMPP v5.0 (0x50)",
  )
  assert_eq(
    @moonsmpp.validate_tlv(@moonsmpp.Tlv::network_error_code(b'\x03', 0x001B)),
    None,
  )
  assert_true(
    @moonsmpp.decode_tlv_human(
      @moonsmpp.Tlv::network_error_code(b'\x03', 0x001B),
    ).contains("GSM"),
  )
  assert_eq(
    @moonsmpp.decode_tlv_human(
      @moonsmpp.Tlv::uint8(@moonsmpp.TAG_CONGESTION_STATE, b'\x2d'),
    ),
    "45% congestion",
  )

  // Invalid message_state (9 > max 8)
  assert_true(
    @moonsmpp.validate_tlv(@moonsmpp.Tlv::message_state(b'\x09')) is Some(_),
  )
  // Invalid sar_msg_ref_num (1 byte instead of 2)
  assert_true(
    @moonsmpp.validate_tlv(
      @moonsmpp.Tlv::uint8(@moonsmpp.TAG_SAR_MSG_REF_NUM, b'\x01'),
    )
    is Some(_),
  )
  // Invalid congestion_state (105 > 100)
  assert_true(
    @moonsmpp.validate_tlv(
      @moonsmpp.Tlv::uint8(@moonsmpp.TAG_CONGESTION_STATE, b'\x69'),
    )
    is Some(_),
  )
  // Missing trailing NUL on receipted_message_id C-Octet TLV
  assert_true(
    @moonsmpp.validate_tlv(
      @moonsmpp.Tlv::new(@moonsmpp.TAG_RECEIPTED_MESSAGE_ID, b"abc"),
    )
    is Some(_),
  )
  // Invalid network_error_code length (2 bytes instead of 3)
  assert_true(
    @moonsmpp.validate_tlv(
      @moonsmpp.Tlv::new(@moonsmpp.TAG_NETWORK_ERROR_CODE, b"\x03\x01"),
    )
    is Some(_),
  )
  // Vendor-specific TLV (0x1400..0x3FFF) is accepted as opaque
  let vendor = @moonsmpp.Tlv::new(0x1422, b"\xca\xfe")
  assert_true(vendor.is_vendor_specific())
  assert_eq(@moonsmpp.validate_tlv(vendor), None)
  assert_eq(@moonsmpp.tlv_tag_name(0x1422), "vendor(0x1422)")
}

///|
test "SMPP absolute and relative time parser validates leap years, UTC offsets, and audit integration" {
  assert_eq(@moonsmpp.parse_smpp_time(""), @moonsmpp.Immediate)
  assert_eq(@moonsmpp.Immediate.format_iso(), "IMMEDIATE")

  // Absolute time: 2024-02-29 23:59:59.5 +08:00 (leap year valid!)
  let leap = @moonsmpp.parse_smpp_time("240229235959532+")
  assert_eq(leap.format_wire(), "240229235959532+")
  assert_eq(leap.format_iso(), "2024-02-29T23:59:59.5+08:00")
  assert_eq(leap.relative_seconds(), None)

  // Negative UTC offset: -05:30 (22 quarters)
  let neg = @moonsmpp.parse_smpp_time("261231083000022-")
  assert_eq(neg.format_iso(), "2026-12-31T08:30:00-05:30")

  // Relative time: 2 days, 3 hours, 15 minutes
  let rel = @moonsmpp.parse_smpp_time("000002031500000R")
  assert_eq(rel.format_wire(), "000002031500000R")
  assert_eq(rel.format_iso(), "P0Y0M2DT3H15M0S")
  assert_eq(rel.relative_seconds(), Some(184500L))

  // Invalid non-leap Feb 29 (2025-02-29) must fail
  try ignore(@moonsmpp.parse_smpp_time("250229120000000+")) catch {
    @moonsmpp.InvalidFieldValue(field~, ..) => assert_eq(field, "smpp_time.day")
    _ => fail("expected InvalidFieldValue")
  } noraise {
    _ => fail("expected Feb 29 on 2025 to fail")
  }

  // Relative time with non-zero tenths must fail
  try ignore(@moonsmpp.parse_smpp_time("000001000000500R")) catch {
    @moonsmpp.InvalidFieldValue(field~, ..) =>
      assert_eq(field, "smpp_time.relative")
    _ => fail("expected InvalidFieldValue")
  } noraise {
    _ => fail("expected non-zero tenths in relative time to fail")
  }

  // audit_pdus flags both invalid time format and invalid TLV schema
  let bad = @moonsmpp.Pdu::new(
    @moonsmpp.SubmitSm,
    1U,
    @moonsmpp.SubmitSm(
      @moonsmpp.ShortMessagePdu::new(
        @moonsmpp.Address::alphanumeric("A"),
        @moonsmpp.Address::international("8613800138000"),
        b"hi",
        schedule_delivery_time="bad-time",
        validity_period="250229120000000+",
      ),
    ),
    tlvs=[@moonsmpp.Tlv::uint8(@moonsmpp.TAG_CONGESTION_STATE, b'\xfe')],
  )
  let report = @moonsmpp.audit_pdus([bad])
  let codes = report.findings.map(f => f.code)
  assert_true(codes.contains("SMPP-TIME-INVALID"))
  assert_true(codes.contains("SMPP-TLV-INVALID"))
}
