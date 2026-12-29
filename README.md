# moonsmpp

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Pure MoonBit **SMPP v3.4 / v5.0** (Short Message Peer-to-Peer) binary protocol library, streaming frame decoder, SMS encoding & multipart reassembly engine, Delivery Receipt (DLR) parser, Sans-I/O session state machine, and compliance auditor.

- **Zero external dependencies** — runs cleanly on `wasm-gc`, `wasm`, `js`, and `native`.
- **Sans-I/O design** — deterministic, transport-agnostic core with no OS socket assumptions, easy to embed in telecom gateways, CI simulators, or browser Wasm packet inspectors.
- **Bounded & fail-closed wire decoding** — enforces SMPP v3.4 field lengths, NUL termination, non-zero response empty-body semantics, configurable `DecodeLimits`, and TLV bounds.

## Features

| Module | Capabilities |
| --- | --- |
| `constants.mbt` / `pdu.mbt` / `codec.mbt` | 26+ standard SMPP v3.4/v5.0 PDUs (`bind_*`, `submit_sm`, `deliver_sm`, `submit_multi`, `query_sm`, `cancel_sm`, `replace_sm`, `data_sm`, `enquire_link`, `alert_notification`, `outbind`, `unbind`, `generic_nack`), big-endian bounded codec, hex helpers |
| `tlv.mbt` | 40+ standard SMPP Optional Parameters (TLV) + vendor TLV range (`0x1400..0x3FFF`) |
| `stream.mbt` | TCP `StreamDecoder` handling arbitrary fragmentation (1-byte chunks), coalesced frames, and oversized frame rejection |
| `encoding.mbt` | 3GPP TS 23.038 GSM-7 (default + `0x1B` extension table), UCS-2 / UTF-16BE (CJK & surrogate pairs), Latin-1, auto `DataCoding` selector |
| `multipart.mbt` | Character-boundary-safe SMS splitting & out-of-order `MultipartReassembler` for both 8-bit/16-bit UDH (`IEI=0x00`/`0x08`) and SAR TLVs (`0x020C`/`0x020E`/`0x020F`) |
| `dlr.mbt` | SMPP Appendix B Delivery Receipt parser/formatter (`10`/`12`-digit timestamps) + `extract_dlr_from_deliver_sm` |
| `session.mbt` | Deterministic Sans-I/O `Session` (ESME / SMSC) enforcing SMPP Section 2.2 state matrix, monotonic sequences, sliding window flow control, keepalive & request timeouts |
| `audit.mbt` | Capture/trace compliance auditor detecting state violations, `short_message` + `message_payload` conflicts, malformed UDH, duplicate TLVs, and unmatched sequences |

## Installation

```bash
moon add PIS567/moonsmpp
```

## Quick Start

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

### 3. Parse Delivery Receipts & Audit a Trace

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

## Runnable CLI

Run the bundled CLI directly from the repository root:

```bash
# End-to-end ESME <-> SMSC Sans-I/O replay (bind, multipart UCS-2 submit, streaming decode, DLR, keepalive, unbind, audit)
moon run cmd/main -- demo

# Decode hex-encoded SMPP frame(s)
moon run cmd/main -- decode-hex 0000001000000015000000000000000a

# Segment a message into wire-ready submit_sm PDUs
moon run cmd/main -- split AuthSvc 8613800138000 "Hello SMPP 50€"

# Parse an SMPP Appendix B Delivery Receipt
moon run cmd/main -- parse-dlr "id:smsc-01 sub:001 dlvrd:001 submit date:2612291405 done date:2612291406 stat:DELIVRD err:000 text:OTP"

# Audit a hex-encoded SMPP trace stream
moon run cmd/main -- audit-hex 0000001000000015000000000000000a0000001080000015000000000000000a
```

## Development & Verification

```bash
moon fmt
moon info
moon check --deny-warn
moon test --target all
moon test --target all --release
```

## Scope & Non-Goals

- `moonsmpp` implements the **SMPP v3.4 / v5.0** ESME–SMSC binary wire protocol, TLVs, stream framing, SMS text encoding & UDH/SAR reassembly, DLR parsing, Sans-I/O session state machine, and compliance auditing.
- It intentionally leaves TCP/TLS transport I/O and billing/storage persistence to the host application so the core remains pure, deterministic, and multi-target (`wasm-gc`, `wasm`, `js`, `native`).

## License

Apache-2.0 — see [LICENSE](LICENSE).
