# MoonSMPP Example Wire Captures

This directory contains 5 real, byte-exact hex-encoded SMPP v3.4/v5.0 protocol capture streams generated and verified by `PIS567/moonsmpp`. Every file can be decoded, byte-dissected, or compliance-audited directly with the `moonsmpp` CLI or pasted into the live WebAssembly Browser Studio.

| File | Scenario | Protocol Features Demonstrated | Expected Audit Result |
| --- | --- | --- | --- |
| `01_bind_and_otp.hex` | Full OTP lifecycle (`bind_transceiver` -> `submit_sm` -> `enquire_link` -> `unbind`) | SMPP v3.4 framing, GSM-7 encoding, `sc_interface_version` & `user_message_reference` TLVs | **PASS** (8 PDUs, 0 findings) |
| `02_chinese_udh_multipart.hex` | Chinese + ASCII long SMS multipart transfer | Auto UCS-2 selection, 8-bit UDH (`ESM_FEATURE_UDHI = 0x40`) segmentation, out-of-order reassembly | **PASS** (6 PDUs, 0 findings) |
| `03_broadcast_v5_tlvs.hex` | SMPP v5.0 Cell Broadcast (`broadcast_sm` -> `query_broadcast_sm` -> `cancel_broadcast_sm`) | SMPP v5.0 command set, `broadcast_area_identifier`, `broadcast_content_type`, `broadcast_rep_num`, `broadcast_frequency_interval`, `broadcast_end_time`, `broadcast_area_success`, `message_payload` | **PASS** (8 PDUs, 0 findings) |
| `04_dlr_reconciliation.hex` | Transaction SMS + SMSC Delivery Receipt (DLR) correlation | Relative `validity_period` (`...R`), Appendix B DLR parsing, `receipted_message_id` + `message_state` + `network_error_code` TLVs | **PASS** (6 PDUs, 0 findings) |
| `05_noncompliant_audit_trace.hex` | Misconfigured ESME/SMSC gateway trace | Triggers `SMPP-STATE-SUBMIT`, `SMPP-TLV-DUP`, `SMPP-TLV-INVALID`, `SMPP-TIME-INVALID` (invalid Feb 30), `SMPP-PAYLOAD-BOTH`, `SMPP-DLR-MISMATCH`, and `SMPP-SEQ-ORPHAN` | **FAIL** (8 PDUs, 4 errors, 2 warnings, 2 info) |

## Quick CLI Commands

### PowerShell (Windows)

```powershell
# Decode PDU summaries from any capture
$hex = (Get-Content examples/03_broadcast_v5_tlvs.hex -Raw).Trim()
moon run cmd/main -- decode-hex $hex

# Byte-accurate wire dissection table (offset, length, section, field, decoded value, hex)
moon run cmd/main -- dissect-hex $hex

# Run compliance auditor on the non-compliant trace
$bad = (Get-Content examples/05_noncompliant_audit_trace.hex -Raw).Trim()
moon run cmd/main -- audit-hex $bad

# Machine-readable JSON audit report
moon run cmd/main -- audit-json $bad
```

### Bash / macOS / Linux

```bash
moon run cmd/main -- decode-hex "$(cat examples/01_bind_and_otp.hex)"
moon run cmd/main -- dissect-hex "$(cat examples/03_broadcast_v5_tlvs.hex)"
moon run cmd/main -- audit-hex "$(cat examples/05_noncompliant_audit_trace.hex)"
```

You can also regenerate any capture directly via `moon run cmd/main -- preset <1..5>`.
