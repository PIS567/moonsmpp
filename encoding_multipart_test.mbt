///|
test "StreamDecoder handles 1-byte chunks and coalesced multi-PDU streams" {
  let p1 = @moonsmpp.Pdu::enquire_link(1U)
  let p2 = @moonsmpp.Pdu::enquire_link_resp(1U)
  let p3 = @moonsmpp.Pdu::unbind(2U)
  let combined = @moonsmpp.encode_pdu(p1) +
    @moonsmpp.encode_pdu(p2) +
    @moonsmpp.encode_pdu(p3)

  // Feed 1 byte at a time
  let dec = @moonsmpp.StreamDecoder::new()
  let out : Array[@moonsmpp.Pdu] = []
  for i in 0..<combined.length() {
    let chunk = Bytes::from_array([combined[i]])
    let got = dec.feed(chunk)
    for p in got {
      out.push(p)
    }
  }
  assert_eq(out, [p1, p2, p3])
  assert_eq(dec.buffered_len(), 0)

  // Feed all 3 coalesced at once
  let dec2 = @moonsmpp.StreamDecoder::new()
  assert_eq(dec2.feed(combined), [p1, p2, p3])
}

///|
test "GSM-7 basic + extension characters and UCS-2 CJK + emoji round-trip" {
  let gsm_text = "Price: 50€ [promo] {OK} ~^\\|"
  assert_true(@moonsmpp.can_encode_gsm7(gsm_text))
  // 9 extended chars (€ [ ] { } ~ ^ \ |) each take 2 septets -> 28 + 9 = 37
  assert_eq(@moonsmpp.gsm7_septet_count(gsm_text), Some(37))
  let gsm_bytes = @moonsmpp.encode_gsm7_unpacked(gsm_text)
  assert_eq(gsm_bytes.length(), 37)
  assert_eq(@moonsmpp.decode_gsm7_unpacked(gsm_bytes), gsm_text)

  let cn_text = "【短信网关】您的验证码为 839201，请在 5 分钟内完成校验 🚀"
  assert_false(@moonsmpp.can_encode_gsm7(cn_text))
  assert_eq(@moonsmpp.choose_data_coding(cn_text), @moonsmpp.Ucs2)
  let ucs2_bytes = @moonsmpp.encode_ucs2(cn_text)
  assert_eq(@moonsmpp.decode_ucs2(ucs2_bytes), cn_text)
}

///|
test "multipart UDH-8bit, UDH-16bit, and SAR TLV split + out-of-order reassembly" {
  let long_cn = "【系统告警】华东集群节点 node-hz-04 内存使用率连续 5 分钟超过 92%，当前活跃连接数 18420，请值班工程师立即登录控制台检查容器日志并确认是否需要自动扩容至备用可用区，防止核心交易链路超时抖动。"
  let src = @moonsmpp.Address::alphanumeric("OpsAlert")
  let dst = @moonsmpp.Address::international("8613900139000")

  // UDH 8-bit out-of-order reassembly
  let parts_udh = @moonsmpp.build_submit_sm_parts(
    src,
    dst,
    long_cn,
    100U,
    0x42,
    mode=@moonsmpp.Udh8Bit,
  )
  assert_true(parts_udh.length() >= 2)
  let reasm = @moonsmpp.MultipartReassembler::new()
  // Feed in reverse order (last segment first!)
  let mut completed : @moonsmpp.ReassembledMessage? = None
  for idx in 0..<parts_udh.length() {
    let rev = parts_udh.length() - 1 - idx
    let wire = @moonsmpp.encode_pdu(parts_udh[rev])
    let decoded = @moonsmpp.decode_pdu(wire)
    completed = reasm.feed(decoded)
  }
  assert_eq(reasm.pending_count(), 0)
  match completed {
    Some(msg) => {
      assert_eq(msg.total_parts, parts_udh.length())
      assert_eq(msg.decode_text(), long_cn)
    }
    None => fail("expected reassembled UDH message")
  }

  // SAR TLV out-of-order reassembly on long GSM-7 with extension chars
  let long_gsm = "Order #998123 confirmed: total 125€ [warehouse-A] {express} | " +
    "Tracking code: TRK-2026-12-29-88412 | " +
    "Support portal: https://status.example.org/orders/998123 ~ thanks for riding with us!"
  let parts_sar = @moonsmpp.build_submit_sm_parts(
    src,
    dst,
    long_gsm,
    200U,
    0xBEEF,
    mode=@moonsmpp.SarTlv,
  )
  assert_eq(parts_sar.length(), 2)
  assert_eq(reasm.feed(parts_sar[1]), None)
  assert_eq(reasm.pending_count(), 1)
  match reasm.feed(parts_sar[0]) {
    Some(msg) => {
      assert_eq(msg.ref_num, Some((0xBEEF : UInt16)))
      assert_eq(msg.decode_text(), long_gsm)
    }
    None => fail("expected reassembled SAR message")
  }
}
