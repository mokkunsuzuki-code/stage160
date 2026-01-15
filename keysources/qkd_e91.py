# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import os
from keysources.base import KeySource, KeyMaterial


class QKDE91KeySource(KeySource):
    """
    Stage155 dev QKD source (placeholder).
    Stage159: keep it simple for now.
    """
    name = "qkd_e91_dev"

    def provide(self, context: bytes) -> KeyMaterial:
        raw = os.urandom(32)
        return KeyMaterial(qkd=raw, kem=None)


# ---- IMPORTANT ALIAS (Stage159 expects this name) ----
E91KeySource = QKDE91KeySource
