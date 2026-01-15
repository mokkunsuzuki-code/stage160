# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations


class ProtocolConfig:
    """
    Minimal config for Stage159/160 handshake.
    """

    def __init__(
        self,
        *,
        suite,
        sig_alg: str,
        kem_alg: str,
        key_len: int,
        enable_qkd: bool = False,
        qkd_seed: int | None = None,
    ):
        self.suite = suite
        self.sig_alg = sig_alg
        self.kem_alg = kem_alg
        self.key_len = int(key_len)
        self.enable_qkd = bool(enable_qkd)
        self.qkd_seed = qkd_seed
