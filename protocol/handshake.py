# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional

from crypto.kdf import hkdf_sha256
from protocol.hs_tlv import (
    CHLO,
    SHLO,
    canonical_body_bytes,
    HS_CHLO,
    HS_SHLO,
    T_MSG_TYPE,
    T_CLIENT_NONCE,
    T_SESSION_ID,
    T_KEM_CT,
    T_QKD_KEY,
)
import crypto.sig_backends as sb

from keysources.qkd_e91 import E91KeySource


HKDF_SALT = b"QSP-160"
HKDF_INFO = b"qsp-session-key-v1"


def derive_session_key(kem_ss: bytes, qkd_key: Optional[bytes], key_len: int) -> bytes:
    ikm = kem_ss if qkd_key is None else (kem_ss + qkd_key)
    return hkdf_sha256(
        ikm=ikm,
        salt=HKDF_SALT,
        info=HKDF_INFO,
        length=int(key_len),
    )


@dataclass(frozen=True)
class HandshakeResult:
    session_id: int
    epoch: int
    session_key: bytes


# =========================
# Client
# =========================
async def client_handshake(io, cfg) -> HandshakeResult:
    """
    Stage160-1 Client handshake (TLV):

    1) Build CHLO body (MSG_TYPE + CLIENT_NONCE)
    2) Sign canonical body bytes
    3) Send CHLO (body + SIG_PUB + SIGNATURE)
    4) Receive SHLO, verify server signature
    5) decap(ct) -> kem_ss
    6) derive session key using KEM (+ optional QKD)
    """
    sig = cfg.suite.get_sig(cfg.sig_alg)   # has signing keypair
    kem = cfg.suite.get_kem(cfg.kem_alg)

    cn = os.urandom(16)
    body = {
        T_MSG_TYPE: bytes([HS_CHLO]),
        T_CLIENT_NONCE: cn,
    }
    body_bytes = canonical_body_bytes(body)
    signature = sig.sign(body_bytes)

    chlo = CHLO(
        client_nonce=cn,
        sig_pub=sig.public_key_bytes(),
        signature=signature,
    )
    await io.send_handshake(chlo.to_bytes())

    shlo_blob = await io.recv_handshake()
    shlo = SHLO.parse(shlo_blob)

    # verify server signature (fail-closed)
    backend = sb.get_sig_backend(cfg.sig_alg)
    shlo_body = shlo.body_fields()
    shlo_body_bytes = canonical_body_bytes(shlo_body)
    if not backend.verify(shlo.sig_pub, shlo_body_bytes, shlo.signature):
        raise RuntimeError("server signature verify failed")

    kem_ss = kem.decap(shlo.kem_ct)

    qkd_key = None
    if cfg.enable_qkd and shlo.qkd_key is not None:
        qkd_key = shlo.qkd_key

    sk = derive_session_key(kem_ss, qkd_key, cfg.key_len)
    return HandshakeResult(session_id=shlo.session_id, epoch=1, session_key=sk)


# =========================
# Server
# =========================
async def server_handshake(io, cfg) -> HandshakeResult:
    """
    Stage160-1 Server handshake (TLV):

    1) Receive CHLO, verify client signature (using included SIG_PUB)
    2) KEM encap -> (ct, kem_ss)
    3) optional QKD key
    4) Build SHLO body (MSG_TYPE + SESSION_ID + KEM_CT + optional QKD_KEY)
    5) Sign canonical body bytes
    6) Send SHLO (body + SIG_PUB + SIGNATURE)
    7) derive session key
    """
    sig = cfg.suite.get_sig(cfg.sig_alg)  # server signing keypair
    kem = cfg.suite.get_kem(cfg.kem_alg)

    chlo_blob = await io.recv_handshake()
    chlo = CHLO.parse(chlo_blob)

    # verify client signature (fail-closed)
    backend = sb.get_sig_backend(cfg.sig_alg)
    chlo_body = chlo.body_fields()
    chlo_body_bytes = canonical_body_bytes(chlo_body)
    if not backend.verify(chlo.sig_pub, chlo_body_bytes, chlo.signature):
        raise RuntimeError("client signature verify failed")

    # KEM: encapsulate
    ct, kem_ss = kem.encap()

    # optional QKD
    qkd_key = None
    if cfg.enable_qkd:
        km = E91KeySource().provide(b"handshake")
        qkd_key = km.qkd

    sid = int.from_bytes(os.urandom(8), "big")

    body = {
        T_MSG_TYPE: bytes([HS_SHLO]),
        T_SESSION_ID: sid.to_bytes(8, "big"),
        T_KEM_CT: bytes(ct),
    }
    if qkd_key is not None:
        body[T_QKD_KEY] = bytes(qkd_key)

    body_bytes = canonical_body_bytes(body)
    signature = sig.sign(body_bytes)

    shlo = SHLO(
        session_id=sid,
        kem_ct=ct,
        qkd_key=qkd_key,
        sig_pub=sig.public_key_bytes(),
        signature=signature,
    )
    await io.send_handshake(shlo.to_bytes())

    sk = derive_session_key(kem_ss, qkd_key, cfg.key_len)
    return HandshakeResult(session_id=sid, epoch=1, session_key=sk)
