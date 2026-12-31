///|
fn assert_contiguous_spans(dis : @moonsmpp.DissectedPdu) -> Unit raise {
  let mut cursor = 0
  for sp in dis.spans {
    assert_eq(sp.offset, cursor)
    assert_true(sp.length > 0)
    assert_eq(sp.hex.length(), sp.length * 2)
    cursor += sp.length
  }
  assert_eq(cursor, dis.total_bytes)
}

///|
test "dissect_pdu produces exact contiguous byte spans covering 100% of bytes across PDU types" {
  let samples : Array[@moonsmpp.Pdu] = [
    @moonsmpp.Pdu::new(
      @moonsmpp.BindTransceiver,
      1U,
      @moonsmpp.BindTransceiver(@moonsmpp.BindRequest::new("esme01", "pass")),
    ),
    @moonsmpp.Pdu::new(
      @moonsmpp.BindTransceiverResp,
      1U,
      @moonsmpp.BindTransceiverResp({ system_id: "smsc01", }),
      tlvs=[@moonsmpp.Tlv::sc_interface_version(b'\x50')],
    ),
    @moonsmpp.Pdu::new(
      @moonsmpp.SubmitSm,
      2U,
      @moonsmpp.SubmitSm(
        @moonsmpp.ShortMessagePdu::new(
          @moonsmpp.Address::alphanumeric("OTP"),
          @moonsmpp.Address::international("8613800138000"),
          @moonsmpp.encode_gsm7_unpacked("Code 123456"),
        ),
      ),
      tlvs=[@moonsmpp.Tlv::user_message_reference(0x0042)],
    ),
    @moonsmpp.Pdu::new(
      @moonsmpp.SubmitSmResp,
      2U,
      @moonsmpp.SubmitSmResp({ message_id: "msg-002", }),
    ),
    @moonsmpp.Pdu::new(
      @moonsmpp.BroadcastSm,
      3U,
      @moonsmpp.BroadcastSm({
        service_type: "CBS",
        source_addr: @moonsmpp.Address::alphanumeric("Gov"),
        message_id: "cb-1",
        priority_flag: b'\x02',
        schedule_delivery_time: "",
        validity_period: "",
        replace_if_present_flag: b'\x00',
        data_coding: @moonsmpp.SmscDefault,
        sm_default_msg_id: b'\x00',
      }),
      tlvs=[@moonsmpp.Tlv::message_payload(b"Emergency drill")],
    ),
    @moonsmpp.Pdu::enquire_link(4U),
    @moonsmpp.Pdu::enquire_link_resp(4U),
    @moonsmpp.Pdu::unbind(5U),
    @moonsmpp.Pdu::unbind_resp(5U),
  ]

  for pdu in samples {
    let wire = @moonsmpp.encode_pdu(pdu)
    let dis = @moonsmpp.dissect_pdu(wire)
    assert_eq(dis.pdu, pdu)
    assert_contiguous_spans(dis)
    let json = dis.to_json_string()
    assert_true(json.contains("\"spans\":["))
    assert_true(dis.format_table().contains(pdu.command_id.name()))
  }
}

///|
test "StreamDecoder amortized compaction handles 500 coalesced PDUs cleanly" {
  let buf = Buffer(capacity=16384)
  let expected : Array[@moonsmpp.Pdu] = Array(capacity=500)
  for i in 1..<=500 {
    let seq = i.reinterpret_as_uint()
    let p = if i % 2 == 0 {
      @moonsmpp.Pdu::enquire_link_resp(seq)
    } else {
      @moonsmpp.Pdu::new(
        @moonsmpp.SubmitSmResp,
        seq,
        @moonsmpp.SubmitSmResp({ message_id: "id-\{i}", }),
      )
    }
    expected.push(p)
    buf.write_bytesview(@moonsmpp.encode_pdu(p)[:])
  }
  let big_wire = buf.to_bytes()
  let dec = @moonsmpp.StreamDecoder::new()
  // Feed in 137-byte chunks to trigger multiple partial frames and compactions
  let got : Array[@moonsmpp.Pdu] = []
  let mut off = 0
  while off < big_wire.length() {
    let take = if off + 137 <= big_wire.length() {
      137
    } else {
      big_wire.length() - off
    }
    let chunk = Bytes::makei(take, j => big_wire[off + j])
    for p in dec.feed(chunk) {
      got.push(p)
    }
    off += take
  }
  assert_eq(got, expected)
  assert_eq(dec.buffered_len(), 0)
  assert_eq(dec.frames_decoded(), 500UL)
  assert_eq(dec.bytes_consumed(), big_wire.length().to_uint64())
}

///|
test "deterministic malformed-frame fuzzing fails closed with SmppError without panics" {
  // Base valid submit_sm with TLV
  let valid = @moonsmpp.encode_pdu(
    @moonsmpp.Pdu::new(
      @moonsmpp.SubmitSm,
      9U,
      @moonsmpp.SubmitSm(
        @moonsmpp.ShortMessagePdu::new(
          @moonsmpp.Address::alphanumeric("Fuzz"),
          @moonsmpp.Address::international("8613800138000"),
          b"Payload",
        ),
      ),
      tlvs=[@moonsmpp.Tlv::sar_msg_ref_num(0x0102)],
    ),
  )

  // Every strict prefix 0 ..< valid.length() must raise SmppError (never panic)
  for prefix_len in 0..<valid.length() {
    let truncated = Bytes::makei(prefix_len, i => valid[i])
    try ignore(@moonsmpp.decode_pdu(truncated)) catch {
      _ => ()
    } noraise {
      _ =>
        fail("truncated prefix of length \{prefix_len} unexpectedly succeeded")
    }
  }

  // Corrupted command_length = 0xFFFFFFFF must fail closed on both decode_pdu and StreamDecoder
  let huge_hdr = @moonsmpp.hex_to_bytes("ffffffff000000040000000000000001")
  try ignore(@moonsmpp.decode_pdu(huge_hdr)) catch {
    @moonsmpp.InvalidCommandLength(..) => ()
    _ => fail("expected InvalidCommandLength")
  } noraise {
    _ => fail("expected InvalidCommandLength")
  }
  let dec = @moonsmpp.StreamDecoder::new()
  try ignore(dec.feed(huge_hdr)) catch {
    @moonsmpp.InvalidCommandLength(..) => assert_eq(dec.buffered_len(), 0)
    _ => fail("expected InvalidCommandLength from StreamDecoder")
  } noraise {
    _ => fail("expected StreamDecoder to reject huge frame")
  }

  // Corrupted TLV claiming length 200 inside a short frame must fail with TruncatedFrame
  let bad_tlv = @moonsmpp.hex_to_bytes(
    "0000001a800000040000000000000001313200042400c8616263",
  )
  try ignore(@moonsmpp.decode_pdu(bad_tlv)) catch {
    @moonsmpp.TruncatedFrame(..) => ()
    _ => fail("expected TruncatedFrame on oversized TLV length")
  } noraise {
    _ => fail("expected TruncatedFrame")
  }
}

///|
test "Session rejects double bind with ESME_RALYBND and enforces BoundTx cannot receive deliver_sm" {
  let esme = @moonsmpp.Session::new(@moonsmpp.Esme, now_ms=0L)
  let smsc = @moonsmpp.Session::new(@moonsmpp.Smsc, now_ms=0L)

  // Bind transmitter only
  let bind_tx = esme.send_bind(
    @moonsmpp.BindTransmitter,
    @moonsmpp.BindRequest::new("tx_client", "pw"),
    10L,
  )
  let s1 = smsc.receive_pdu(bind_tx, 20L)
  ignore(esme.receive_pdu(s1.outgoing[0], 30L))
  assert_eq(esme.state(), @moonsmpp.BoundTx)
  assert_eq(smsc.state(), @moonsmpp.BoundTx)

  // Second bind sent to already-bound SMSC must respond with ESME_RALYBND
  let dup_bind = @moonsmpp.Pdu::new(
    @moonsmpp.BindTransmitter,
    99U,
    @moonsmpp.BindTransmitter(@moonsmpp.BindRequest::new("tx_client", "pw")),
  )
  let s2 = smsc.receive_pdu(dup_bind, 40L)
  assert_eq(s2.outgoing.length(), 1)
  assert_eq(s2.outgoing[0].command_status, @moonsmpp.EsmeRalybnd)

  // DeliverSm received by BoundTx ESME must be rejected with ESME_RINVBNDSTS
  let unsolicited_deliver = @moonsmpp.Pdu::new(
    @moonsmpp.DeliverSm,
    5U,
    @moonsmpp.DeliverSm(
      @moonsmpp.ShortMessagePdu::new(
        @moonsmpp.Address::international("8613800138000"),
        @moonsmpp.Address::alphanumeric("TX"),
        b"hello",
      ),
    ),
  )
  let e_rej = esme.receive_pdu(unsolicited_deliver, 50L)
  assert_eq(e_rej.outgoing.length(), 1)
  assert_eq(e_rej.outgoing[0].command_status, @moonsmpp.EsmeRinvbndsts)
}
