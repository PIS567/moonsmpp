# moonsmpp

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![WebAssembly Studio](https://img.shields.io/badge/Live_Demo-MoonSMPP_Studio_(wasm--gc)-38bdf8.svg)](https://pis567.github.io/moonsmpp/)
[![mooncakes.io](https://img.shields.io/badge/mooncakes.io-PIS567%2Fmoonsmpp-818cf8.svg)](https://mooncakes.io/docs/PIS567/moonsmpp)

Pure MoonBit **SMPP v3.4 / v5.0** (Short Message Peer-to-Peer) binary protocol library, streaming frame decoder, 3GPP TS 23.038 packed GSM-7 / UCS-2 / UDH / SAR multipart engine, 55+ TLV schema validator, SMPP timestamp & Delivery Receipt (DLR) parsers, byte-accurate wire dissector, Sans-I/O session state machine, compliance auditor, CLI, and interactive zero-import **`wasm-gc` Browser Studio**.

- **Zero external dependencies** — compiles cleanly across `wasm-gc`, `wasm`, `js`, and `native`.
- **Interactive Browser Studio (`wasm-gc`)** — try wire-level byte dissection, live SMS segmentation, compliance auditing, and ESME <-> SMSC replay directly in your browser at **[pis567.github.io/moonsmpp](https://pis567.github.io/moonsmpp/)** (~152 KB `wasm-gc` module with **0 host imports**).
- **Bounded & fail-closed wire codec** — enforces SMPP v3.4 / v5.0 field limits, NUL termination, non-zero response empty-body semantics, configurable `DecodeLimits`, and TLV length/range validation without panics on untrusted or fuzzed bytes.
- **Sans-I/O core** — deterministic, transport-agnostic ESME / SMSC state machine with no OS socket assumptions.

## Features & Architecture

| Module | Capabilities |
| --- | --- |
| `constants.mbt` / `pdu.mbt` / `codec.mbt` | 32 standard SMPP v3.4 / v5.0 PDUs (`bind_*`, `submit_sm`, `deliver_sm`, `submit_multi`, `query_sm`, `cancel_sm`, `replace_sm`, `data_sm`, `enquire_link`, `alert_notification`, `outbind`, `unbind`, `generic_nack`, plus **SMPP v5.0 Cell Broadcast**: `broadcast_sm`, `query_broadcast_sm`, `cancel_broadcast_sm` & responses), bounded big-endian codec, hex helpers |
| `tlv.mbt` / `tlv_schema.mbt` | 55+ standard SMPP v3.4 / v5.0 Optional Parameter (TLV) schemas with version tagging, length/range/C-string validation (`validate_tlv`), human-readable decoder (`decode_tlv_human`), and vendor TLV range (`0x1400..0x3FFF`) |
| `stream.mbt` | Amortized O(1) read-cursor TCP `StreamDecoder` handling arbitrary fragmentation (1-byte chunks), 500+ coalesced PDU bursts, telemetry (`frames_decoded`, `bytes_consumed`), and oversized frame rejection |
| `encoding.mbt` / `gsm7_packed.mbt` | 3GPP TS 23.038 unpacked & **bit-packed 7-bit GSM-7** with UDH fill-bit alignment (`udh_fill_bits`, `pack_gsm7_with_udh`), **National Language Single-Shift tables** (Turkish / Spanish / Portuguese), typed UDH IE codec (8/16-bit concat, 8/16-bit ports, MWI, national shift), UCS-2 / UTF-16BE (CJK & surrogate pairs), Latin-1, auto `DataCoding` selector |
| `multipart.mbt` | Character-boundary-safe SMS splitting & out-of-order `MultipartReassembler` for 8-bit/16-bit UDH (`IEI=0x00`/`0x08`) and SAR TLVs (`0x020C`/`0x020E`/`0x020F`) |
| `time.mbt` / `dlr.mbt` | SMPP v3.4 / v5.0 `YYMMDDhhmmsstnnp` absolute (with leap-year & quarter-hour UTC offset checks) and relative (`...R`) timestamp parser + Appendix B Delivery Receipt parser/formatter (`10`/`12`-digit timestamps) + `extract_dlr_from_deliver_sm` |
| `inspect.mbt` | Byte-accurate `dissect_pdu` wire dissector guaranteeing contiguous 100% byte-span coverage (`header`/`body`/`tlv`), terminal table formatter, and zero-dependency JSON serializers (`DissectedPdu`, `AuditReport`, `DeliveryReceipt`) |
| `session.mbt` | Deterministic Sans-I/O `Session` (ESME / SMSC) enforcing SMPP Section 2.2 role/state matrix (`ESME_RALYBND`, `BoundTx` / `BoundRx` / `BoundTrx`), monotonic sequences, sliding window flow control, keepalive & request timeouts |
| `audit.mbt` | Trace compliance auditor detecting state violations (`submit_sm`/`deliver_sm`/`broadcast_sm` before bind), `short_message` + `message_payload` mutual exclusion, invalid timestamps, duplicate & schema-invalid TLVs, malformed UDH, DLR TLV/body ID mismatches, and unmatched/orphan sequences |
| `cmd/main` / `cmd/wasm` / `web/` | Full runnable CLI (`demo`, `decode-hex`, `dissect-hex`, `dissect-json`, `split`, `pack-gsm7`, `parse-dlr`, `parse-time`, `audit-hex`, `audit-json`, `preset`) + zero-import `wasm-gc` Browser Studio |

## Installation

```bash
moon add PIS567/moonsmpp
```

## Quick Start

All examples below are executable `mbt check` tests verified by `moon test`.

### 1. Encode & Decode an SMPP PDU

```mbt check
///|
test "readme encode and decode submit_sm" {
  let sm = @moonsmpp.ShortMessagePdu::new(
    @moonsmpp.Address::alphanumeric("AuthSvc"),
    @moonsmpp.Address::international("8613800138000"),
    @moonsmpp.encode_gsm7_unpacked("Your verification code is 492817"),
    registered_delivery=b'\x01',
  )
  let pdu = @moonsmpp.Pdu::new(@moonsmpp.SubmitSm, 1U, @moonsmpp.SubmitSm(sm))
  let wire = @moonsmpp.encode_pdu(pdu)
  let decoded = @moonsmpp.decode_pdu(wire)
  assert_eq(decoded, pdu)
}
```

### 2. Automatic Multipart Split & Out-of-Order Reassembly (Chinese / UCS-2 + UDH)

```mbt check
///|
test "readme multipart split and reassembly" {
  let text = "【MoonSMPP】这是一条超过 70 个字符的中文测试短信，用于验证自动选择 UCS-2 编码、按字符边界切分 8-bit UDH 分片，并在接收端按乱序完成无损重组与文本解码。"
  let parts = @moonsmpp.build_submit_sm_parts(
    @moonsmpp.Address::alphanumeric("Demo"),
    @moonsmpp.Address::international("8613900139000"),
    text,
    10U,
    0x33,
    mode=@moonsmpp.Udh8Bit,
  )
  assert_true(parts.length() >= 2)
  let reasm = @moonsmpp.MultipartReassembler::new()
  // Feed segments in reverse order
  let mut result : @moonsmpp.ReassembledMessage? = None
  for i in 0..<parts.length() {
    result = reasm.feed(parts[parts.length() - 1 - i])
  }
  match result {
    Some(msg) => assert_eq(msg.decode_text(), text)
    None => fail("expected reassembled message")
  }
}
```

### 3. SMPP v5.0 Cell Broadcast & TLV Schema Validation

```mbt check
///|
test "readme v5 broadcast and tlv schema validation" {
  let pdu = @moonsmpp.Pdu::new(
    @moonsmpp.BroadcastSm,
    2U,
    @moonsmpp.BroadcastSm({
      service_type: "CBS",
      source_addr: @moonsmpp.Address::alphanumeric("ALERT"),
      message_id: "cbs-001",
      priority_flag: b'\x03',
      schedule_delivery_time: "261231160000032+",
      validity_period: "000000020000000R",
      replace_if_present_flag: b'\x00',
      data_coding: @moonsmpp.SmscDefault,
      sm_default_msg_id: b'\x00',
    }),
    tlvs=[
      @moonsmpp.Tlv::uint16(@moonsmpp.TAG_BROADCAST_REP_NUM, 0x0003),
      @moonsmpp.Tlv::message_payload(
        @moonsmpp.encode_gsm7_unpacked("Weather Alert"),
      ),
    ],
  )
  let wire = @moonsmpp.encode_pdu(pdu)
  let dis = @moonsmpp.dissect_pdu(wire)
  assert_eq(dis.total_bytes, wire.length())
  assert_eq(dis.decoded_text, Some("Weather Alert"))
  assert_eq(dis.tlv_issues.length(), 0)
  // Out-of-range privacy_indicator (valid range 0..3) is caught by validate_tlv
  let bad_tlv = @moonsmpp.Tlv::uint8(@moonsmpp.TAG_PRIVACY_INDICATOR, b'\x09')
  assert_true(@moonsmpp.validate_tlv(bad_tlv) is Some(_))
}
```

### 4. 3GPP TS 23.038 Packed 7-Bit GSM-7 & SMPP Timestamp Parsing

```mbt check
///|
test "readme packed gsm7 vector and smpp time parser" {
  // Known 3GPP TS 23.038 test vector: "hellohello" -> e8329bfd4697d9ec37
  let (packed, septets) = @moonsmpp.encode_gsm7_packed("hellohello")
  assert_eq(septets, 10)
  assert_eq(@moonsmpp.bytes_to_hex(packed), "e8329bfd4697d9ec37")
  assert_eq(@moonsmpp.decode_gsm7_packed(packed, septets), "hellohello")
  // Absolute UTC+08:00 timestamp and 24-hour relative validity period
  let abs_t = @moonsmpp.parse_smpp_time("261231235959032+")
  assert_eq(abs_t.format_iso(), "2026-12-31T23:59:59+08:00")
  let rel_t = @moonsmpp.parse_smpp_time("000001000000000R")
  assert_eq(rel_t.relative_seconds(), Some(86400L))
}
```

### 5. Parse Delivery Receipts & Audit a Trace

```mbt check
///|
test "readme parse dlr and audit clean session" {
  let dlr = @moonsmpp.parse_dlr(
    "id:smsc-001 sub:001 dlvrd:001 submit date:2612291400 done date:2612291401 stat:DELIVRD err:000 text:OK",
  )
  assert_eq(dlr.stat, @moonsmpp.Delivered)
  let report = @moonsmpp.audit_pdus([
    @moonsmpp.Pdu::new(
      @moonsmpp.BindTransceiver,
      1U,
      @moonsmpp.BindTransceiver(@moonsmpp.BindRequest::new("esme", "pw")),
    ),
    @moonsmpp.Pdu::new(
      @moonsmpp.BindTransceiverResp,
      1U,
      @moonsmpp.BindTransceiverResp({ system_id: "smsc", }),
    ),
    @moonsmpp.Pdu::enquire_link(2U),
    @moonsmpp.Pdu::enquire_link_resp(2U),
  ])
  assert_eq(report.error_count, 0)
}
```

### 6. Byte-Accurate Wire Dissection & JSON Export

```mbt check
///|
test "readme byte-accurate dissect_pdu spans cover 100 percent of wire" {
  let pdu = @moonsmpp.Pdu::new(
    @moonsmpp.BindTransceiverResp,
    7U,
    @moonsmpp.BindTransceiverResp({ system_id: "smsc_core", }),
    tlvs=[@moonsmpp.Tlv::sc_interface_version(@moonsmpp.INTERFACE_VERSION_50)],
  )
  let wire = @moonsmpp.encode_pdu(pdu)
  let dis = @moonsmpp.dissect_pdu(wire)
  let mut offset = 0
  for sp in dis.spans {
    assert_eq(sp.offset, offset)
    offset += sp.length
  }
  assert_eq(offset, wire.length())
  assert_true(dis.to_json_string().contains("\"bind_transceiver_resp\""))
}
```

## Example Wire Captures (`examples/`)

Five real, byte-exact hex captures live in [`examples/`](examples/README.md):

| Capture | Description | Audit Outcome |
| --- | --- | --- |
| [`examples/01_bind_and_otp.hex`](examples/01_bind_and_otp.hex) | Full v3.4 OTP lifecycle (`bind_transceiver` -> `submit_sm` -> `enquire_link` -> `unbind`) | PASS (8 PDUs, 0 findings) |
| [`examples/02_chinese_udh_multipart.hex`](examples/02_chinese_udh_multipart.hex) | Chinese long SMS with auto UCS-2 & 8-bit UDH concatenation | PASS (6 PDUs, 0 findings) |
| [`examples/03_broadcast_v5_tlvs.hex`](examples/03_broadcast_v5_tlvs.hex) | SMPP v5.0 Cell Broadcast (`broadcast_sm` / `query_broadcast_sm` / `cancel_broadcast_sm` + 6 CBS TLVs) | PASS (8 PDUs, 0 findings) |
| [`examples/04_dlr_reconciliation.hex`](examples/04_dlr_reconciliation.hex) | Relative validity period + Appendix B DLR + `receipted_message_id` / `network_error_code` TLVs | PASS (6 PDUs, 0 findings) |
| [`examples/05_noncompliant_audit_trace.hex`](examples/05_noncompliant_audit_trace.hex) | Non-compliant gateway trace triggering 7 distinct audit rule codes | FAIL (4 errors, 2 warnings, 2 info) |

## Runnable CLI

Run the bundled CLI directly from the repository root:

```bash
# End-to-end ESME <-> SMSC Sans-I/O replay (bind, multipart UCS-2 submit, 17B streaming decode, DLR, keepalive, unbind, audit)
moon run cmd/main -- demo

# Emit any built-in example capture (1..5) and inspect it
moon run cmd/main -- preset 3

# Byte-offset wire dissection table or machine-readable JSON
moon run cmd/main -- dissect-hex "$(cat examples/01_bind_and_otp.hex)"
moon run cmd/main -- dissect-json 0000001000000015000000000000000a

# Segment an SMS into wire-ready submit_sm PDUs or pack 3GPP 7-bit GSM-7
moon run cmd/main -- split AuthSvc 8613800138000 "Hello SMPP 50€"
moon run cmd/main -- pack-gsm7 "hellohello"

# Parse Appendix B Delivery Receipt or SMPP timestamp
moon run cmd/main -- parse-dlr "id:smsc-01 sub:001 dlvrd:001 submit date:2612291405 done date:2612291406 stat:DELIVRD err:000 text:OTP"
moon run cmd/main -- parse-time "261231235959032+"

# Audit a hex-encoded SMPP capture stream (human text or JSON)
moon run cmd/main -- audit-hex "$(cat examples/05_noncompliant_audit_trace.hex)"
moon run cmd/main -- audit-json "$(cat examples/05_noncompliant_audit_trace.hex)"
```

## Browser Studio (`wasm-gc`)

`cmd/wasm` compiles `PIS567/moonsmpp` into a standalone ~152 KB `wasm-gc` module (`web/moonsmpp.wasm`) with **zero host imports**. Rebuild and serve locally:

```bash
bash scripts/build-web.sh
python3 -m http.server 8080 --directory web
# Open http://localhost:8080
```

## Development & Verification

```bash
moon fmt
moon info
moon check --target all --deny-warn
moon test --target all
moon test --target all --release
```

## Scope & Non-Goals

- `moonsmpp` implements the **SMPP v3.4 / v5.0** ESME–SMSC binary wire protocol (including v5.0 Cell Broadcast), 55+ TLV schemas, stream framing, 3GPP TS 23.038 packed/unpacked GSM-7 & UCS-2 encoding, UDH/SAR multipart reassembly, timestamp & DLR parsing, byte-accurate wire dissection, Sans-I/O session state machine, and compliance auditing.
- It intentionally leaves TCP/TLS transport I/O and billing/storage persistence to the host application so the core remains pure, deterministic, and multi-target (`wasm-gc`, `wasm`, `js`, `native`).

## License

Apache-2.0 — see [LICENSE](LICENSE).
