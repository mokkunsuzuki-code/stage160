# QSP Stage160 – Wire Specification Fixation

MIT License © 2025 Motohiro Suzuki

---

## Overview

**QSP Stage160** defines the **fixed, language-independent wire format** of  
QSP (Quantum Secure Protocol).

Until Stage159, QSP was a working research implementation.
Stage160 elevates QSP into a **re-implementable protocol** by explicitly fixing
how bytes are laid out on the wire.

This stage is a prerequisite for:
- Third-party review
- Independent reimplementation
- Long-term protocol evolution

---

## What Is Fixed in Stage160?

Stage160 fixes **how QSP frames are encoded as bytes**, not cryptographic strength.

### ✔ Fixed
- Binary frame structure
- Header layout and field sizes
- Frame type identifiers (FT_*)
- Payload encoding rule (TLV)
- Versioning and extension rules

### ✖ Not Fixed
- Specific cryptographic algorithms
- Security strength claims
- Production readiness

---

## Key Design Choices

### 1. Language-Independent Binary Format
All frames are defined in terms of:
- Integer sizes
- Byte order (network byte order)
- Deterministic parsing rules

No JSON or language-specific encoding is used on the wire.

---

### 2. TLV-Based Payload

Payloads are encoded using **TLV (Type–Length–Value)**.

This allows:
- Optional fields
- Forward-compatible extensions
- Safe ignoring of unknown elements

---

### 3. Explicit Versioning

The frame header includes a protocol version.
Rules are defined so that:
- New TLVs can be added safely
- Old implementations do not break
- Backward compatibility is preserved where possible

---

### 4. QSP-Native Specification

Stage160 is **intentionally independent** of:
- ETSI GS QKD 014
- IETF drafts
- Vendor-specific formats

This keeps QSP free to evolve as a research protocol.

---

## Frame Types (FT_*)

| Frame Type | Purpose |
|-----------|---------|
| FT_HANDSHAKE | Session establishment |
| FT_APP_DATA  | Encrypted application data |
| FT_REKEY     | Rekey control |
| FT_CLOSE     | Session termination |

---

## Intended Audience

Stage160 is designed for:
- Researchers
- Protocol designers
- Implementers evaluating post-quantum + QKD hybrids

It is **not intended for production deployment**.

---

## Project Status

- Research-grade
- Prototype implementation
- Specification-first design
- No formal security proof claimed

---

## License

MIT License © 2025 Motohiro Suzuki

---

## Next Steps

Planned future stages include:
- APP_DATA TLV formalization
- Explicit state machine specification
- Multi-language reference implementations