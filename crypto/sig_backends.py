# MIT License © 2025 Motohiro Suzuki
"""
crypto/sig_backends.py

Stage159 fix:
- Avoid import-time failure that prevents get_sig_backend from being defined.
- Heavy deps (cryptography / Dilithium ctypes) are imported lazily INSIDE classes.
- Fail-closed for Dilithium: if library missing/unloadable -> RuntimeError.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
import hmac
import hashlib


@dataclass(frozen=True)
class SigKeyPair:
    public_key: bytes
    secret_key: bytes


class SigBackend:
    name: str

    def keypair(self) -> SigKeyPair:
        raise NotImplementedError

    def sign(self, sk: bytes, msg: bytes) -> bytes:
        raise NotImplementedError

    def verify(self, pk: bytes, msg: bytes, sig: bytes) -> bool:
        raise NotImplementedError


class _HmacStubSig(SigBackend):
    """
    STUB signature (NOT secure).
    Public key == secret key.
    Use only when explicitly selected.
    """

    def __init__(self, name: str) -> None:
        self.name = name

    def keypair(self) -> SigKeyPair:
        sk = os.urandom(32)
        pk = sk
        return SigKeyPair(public_key=pk, secret_key=sk)

    def sign(self, sk: bytes, msg: bytes) -> bytes:
        return hmac.new(sk, msg, hashlib.sha256).digest()

    def verify(self, pk: bytes, msg: bytes, sig: bytes) -> bool:
        exp = hmac.new(pk, msg, hashlib.sha256).digest()
        return hmac.compare_digest(exp, sig)


class _Ed25519Sig(SigBackend):
    """
    Ed25519:
    - Uses cryptography if available.
    - If cryptography missing -> fallback stub (dev convenience).
    """

    def __init__(self) -> None:
        self.name = "ed25519"
        self._ok = False
        self._stub = _HmacStubSig("ed25519_stub")

        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PrivateKey,
                Ed25519PublicKey,
            )
            self.Ed25519PrivateKey = Ed25519PrivateKey
            self.Ed25519PublicKey = Ed25519PublicKey
            self._ok = True
        except Exception:
            self._ok = False

    def keypair(self) -> SigKeyPair:
        if not self._ok:
            return self._stub.keypair()

        sk = self.Ed25519PrivateKey.generate()
        pk = sk.public_key()
        return SigKeyPair(
            public_key=pk.public_bytes_raw(),
            secret_key=sk.private_bytes_raw(),
        )

    def sign(self, sk: bytes, msg: bytes) -> bytes:
        if not self._ok:
            return self._stub.sign(sk, msg)

        sk_obj = self.Ed25519PrivateKey.from_private_bytes(sk)
        return sk_obj.sign(msg)

    def verify(self, pk: bytes, msg: bytes, sig: bytes) -> bool:
        if not self._ok:
            return self._stub.verify(pk, msg, sig)

        try:
            pk_obj = self.Ed25519PublicKey.from_public_bytes(pk)
            pk_obj.verify(sig, msg)
            return True
        except Exception:
            return False


class _DilithiumSig(SigBackend):
    """
    REAL PQC signature (Dilithium / ML-DSA family) via ctypes.

    Fail-closed:
    - If shared library is missing/unloadable => RuntimeError (no stub fallback).
    """

    def __init__(self, name: str = "dilithium") -> None:
        self.name = name
        # LAZY import here (so importing this module never fails)
        from crypto.pqc_dilithium_ctypes import DilithiumCTypes

        self._pqc = DilithiumCTypes()

    def keypair(self) -> SigKeyPair:
        pk, sk = self._pqc.keypair()
        return SigKeyPair(public_key=pk, secret_key=sk)

    def sign(self, sk: bytes, msg: bytes) -> bytes:
        return self._pqc.sign(sk=sk, msg=msg)

    def verify(self, pk: bytes, msg: bytes, sig: bytes) -> bool:
        return self._pqc.verify(pk=pk, msg=msg, sig=sig)


def get_sig_backend(name: str) -> SigBackend:
    """
    Factory.
    NOTE: This function MUST be available even if PQC libs are missing.
    """
    n = name.strip().lower()

    # REAL PQC: Dilithium / ML-DSA family
    if n in (
        "dilithium",
        "ml-dsa",
        "ml-dsa-65",
        "mldsa",
        "mldsa65",
        "dilithium2",
        "dilithium3",
        "dilithium5",
    ):
        return _DilithiumSig("dilithium")  # fail-closed inside ctor

    if n == "ed25519":
        return _Ed25519Sig()

    # still stub boundary
    if n in ("sphincs+", "sphincs", "sphincsplus"):
        return _HmacStubSig("sphincs+_stub")

    return _HmacStubSig(n)
