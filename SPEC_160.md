# MIT License © 2025 Motohiro Suzuki

# QSP Stage160 Specification
## Wire Format Fixation (QSP-native)

## Status
Research Grade / Draft v1.0

---

## 1. Purpose

Stage160 defines the **language-independent wire format** for QSP (Quantum Secure Protocol).

The goal is to transform QSP from a Python-based prototype
into a **re-implementable protocol specification** that can be:

- Implemented in any programming language
- Reviewed by third parties
- Extended without breaking compatibility

This specification is **QSP-native** and intentionally **independent of ETSI GS QKD 014**.

---

## 2. Design Principles

- Binary-first (no JSON on the wire)
- Deterministic parsing
- Fail-closed on malformed input
- Explicit versioning
- Forward-compatible extension rules

---

## 3. Frame Overview

All QSP messages are transported as **QSP Frames**.

+-------------------------------+
| QSP Frame Header (fixed) |
+-------------------------------+
| Payload (TLV sequence) |
+-------------------------------+

yaml
コードをコピーする

---

## 4. Fixed Header Format

Network byte order (big-endian).

| Field       | Size | Description |
|------------|------|-------------|
| magic      | u32  | 0x51535031 ("QSP1") |
| version    | u16  | Protocol version (currently 0x0100) |
| frame_type | u8   | FT_* value |
| flags      | u8   | Reserved (0) |
| session_id | u64  | Session identifier |
| epoch      | u32  | Rekey epoch |
| seq        | u32  | Frame sequence number |
| length     | u32  | Payload length |

---

## 5. Frame Types (FT_*)

| Name | Value | Description |
|----|----|----|
| FT_HANDSHAKE | 1 | Handshake messages |
| FT_APP_DATA  | 2 | Encrypted application data |
| FT_REKEY     | 3 | Rekey control frame |
| FT_CLOSE     | 4 | Session close |

---

## 6. Payload Encoding (TLV)

Payload is encoded as a **sequence of TLV elements**.

### TLV Format

| Field | Size | Description |
|-----|------|-------------|
| Type | u8   | Element type |
| Len  | u16  | Value length |
| Val  | N    | Raw bytes |

TLVs may appear in any order unless explicitly constrained.

---

## 7. Handshake TLVs (FT_HANDSHAKE)

| Type | Meaning |
|----|----|
| 0x01 | ClientHello |
| 0x02 | ServerHello |
| 0x10 | Signature |
| 0x20 | KEM Ciphertext |
| 0x30 | QKD Key Material (optional) |

---

## 8. Versioning Rules

- Minor-compatible changes MAY add new TLV types
- Existing TLV meanings MUST NOT change
- Unknown TLVs MUST be safely ignored

---

## 9. Security Notes

- This specification does NOT claim cryptographic strength guarantees
- It defines **structure and parsing rules only**
- Cryptographic primitives are intentionally pluggable

---

## 10. Non-Goals

- No dependency on ETSI GS QKD 014
- No mandatory cryptographic algorithm set
- No production readiness claim

---

## 11. Conclusion

Stage160 establishes QSP as a **protocol with a fixed wire specification**.

This is the minimum requirement for:
- Third-party review
- Independent reimplementation
- Long-term protocol evolution