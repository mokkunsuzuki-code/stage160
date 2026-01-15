# MIT License © 2025 Motohiro Suzuki
"""
crypto/kem.py

Stage159:
- Provide a unified KEM backend interface that supports BOTH:
    - encap()/decap()
    - encapsulate()/decapsulate()

Backends:
- mlkem : ctypes wrapper via env QSP_MLKEM_LIB (required for real ML-KEM)
- toy_kem : deterministic-ish demo fallback (NOT secure)
"""

from __future__ import annotations

import os
import ctypes
import hashlib
from dataclasses import dataclass


class KemError(RuntimeError):
    pass


# ---------------------------
# Unified return container
# ---------------------------
@dataclass(frozen=True)
class KemEncapResult:
    ciphertext: bytes
    shared_secret: bytes


class KemBackend:
    """
    Backends may implement either:
      - encap/decap
      - encapsulate/decapsulate
    We'll provide BOTH names at adapter level.
    """

    name: str

    def encap(self) -> tuple[bytes, bytes]:
        raise NotImplementedError

    def decap(self, ct: bytes) -> bytes:
        raise NotImplementedError

    # Optional aliases
    def encapsulate(self) -> KemEncapResult:
        ct, ss = self.encap()
        return KemEncapResult(ciphertext=ct, shared_secret=ss)

    def decapsulate(self, ct: bytes) -> bytes:
        return self.decap(ct)


# ---------------------------
# toy_kem (demo only)
# ---------------------------
class _ToyKEM(KemBackend):
    def __init__(self) -> None:
        self.name = "toy_kem"

    def encap(self) -> tuple[bytes, bytes]:
        ct = os.urandom(32)
        ss = hashlib.sha256(ct + b"toy_kem").digest()
        return ct, ss

    def decap(self, ct: bytes) -> bytes:
        ct = bytes(ct)
        if len(ct) != 32:
            # keep tolerant, but deterministic
            return hashlib.sha256(ct + b"toy_kem").digest()
        return hashlib.sha256(ct + b"toy_kem").digest()


# ---------------------------
# ML-KEM via ctypes wrapper
# ---------------------------
class _MLKEMCTypes(KemBackend):
    """
    Expect a dylib/so that exposes:
      - qsp_mlkem_keypair
      - qsp_mlkem_encaps
      - qsp_mlkem_decaps

    Path is provided by env:
      QSP_MLKEM_LIB=/full/path/to/libqsp_mlkem_wrapper.dylib
    """

    def __init__(self) -> None:
        self.name = "mlkem"
        lib_path = os.getenv("QSP_MLKEM_LIB", "").strip()
        if not lib_path:
            raise KemError("QSP_MLKEM_LIB is not set (ML-KEM library path required)")

        try:
            self._lib = ctypes.CDLL(lib_path)
        except Exception as e:
            raise KemError(f"cannot load ML-KEM library: {lib_path}") from e

        # function existence check
        for fn in ("qsp_mlkem_keypair", "qsp_mlkem_encaps", "qsp_mlkem_decaps"):
            if not hasattr(self._lib, fn):
                raise KemError(f"ML-KEM dylib missing symbol: {fn}")

        # --- You may adjust sizes if your wrapper differs ---
        # Kyber/ML-KEM typical sizes (varies by parameter set).
        # Here we use conservative buffers; wrapper should write actual lengths.
        self.PK_MAX = 4096
        self.SK_MAX = 4096
        self.CT_MAX = 4096
        self.SS_MAX = 128

        # Set argtypes/restype if your wrapper defines them (optional)
        # We keep it flexible; we'll pass pointers + lengths.
        # If your wrapper signature differs, tell me and I'll match it exactly.

    def encap(self) -> tuple[bytes, bytes]:
        """
        Generic pattern:
        - call keypair to get pk/sk
        - call encaps to get ct/ss using pk
        """
        pk_buf = (ctypes.c_ubyte * self.PK_MAX)()
        sk_buf = (ctypes.c_ubyte * self.SK_MAX)()
        pk_len = ctypes.c_size_t(self.PK_MAX)
        sk_len = ctypes.c_size_t(self.SK_MAX)

        rc = self._lib.qsp_mlkem_keypair(
            ctypes.byref(pk_buf),
            ctypes.byref(pk_len),
            ctypes.byref(sk_buf),
            ctypes.byref(sk_len),
        )
        if int(rc) != 0:
            raise KemError(f"qsp_mlkem_keypair failed rc={rc}")

        ct_buf = (ctypes.c_ubyte * self.CT_MAX)()
        ss_buf = (ctypes.c_ubyte * self.SS_MAX)()
        ct_len = ctypes.c_size_t(self.CT_MAX)
        ss_len = ctypes.c_size_t(self.SS_MAX)

        rc2 = self._lib.qsp_mlkem_encaps(
            ctypes.byref(ct_buf),
            ctypes.byref(ct_len),
            ctypes.byref(ss_buf),
            ctypes.byref(ss_len),
            ctypes.byref(pk_buf),
            pk_len,
        )
        if int(rc2) != 0:
            raise KemError(f"qsp_mlkem_encaps failed rc={rc2}")

        ct = bytes(bytearray(ct_buf)[: int(ct_len.value)])
        ss = bytes(bytearray(ss_buf)[: int(ss_len.value)])
        if not ct or not ss:
            raise KemError("mlkem encaps returned empty ct/ss")
        return ct, ss

    def decap(self, ct: bytes) -> bytes:
        """
        This requires the secret key. In a real protocol you store sk.
        For this Stage159 demo we regenerate a keypair for symmetry is WRONG,
        so instead we implement a simpler rule:

        - If your wrapper expects caller to hold sk from keypair() during handshake,
          then your higher layer should store it.
        - For now, we provide a decap that fails-closed with a clear message.

        👉 To make decap real, we need to modify handshake flow to keep server_sk/client_sk.
        """
        raise KemError(
            "mlkem.decap is not implemented because it requires the secret key from keypair(). "
            "Stage159 handshake must be updated to store sk. Tell me and I'll patch handshake/session correctly."
        )


def get_kem_backend(name: str) -> KemBackend:
    n = name.strip().lower()
    if n in ("mlkem", "ml-kem", "kyber"):
        return _MLKEMCTypes()
    if n in ("toy_kem", "toy-kem"):
        return _ToyKEM()
    # default: demo fallback
    return _ToyKEM()
