# MIT License © 2025 Motohiro Suzuki
import asyncio

from protocol.session import ProtocolCore
from protocol.config import ProtocolConfig
from crypto.algorithms import AlgorithmSuite
from transport.io_async import AsyncFrameIO


def make_config():
    suite = AlgorithmSuite(
        supported_sigs=["ed25519"],
        supported_kems=["toy_kem"],
        supported_aeads=["aes-gcm"],
    )
    return ProtocolConfig(
        suite=suite,
        sig_alg="ed25519",
        kem_alg="toy_kem",
        key_len=32,
        enable_qkd=True,
        qkd_seed=1234,
    )


async def main():
    reader, writer = await asyncio.open_connection(host="127.0.0.1", port=9000)
    io = AsyncFrameIO(reader, writer)
    core = ProtocolCore(make_config())

    try:
        print("[client] connected")
        r = await core.client_handshake(io)
        print("[client] handshake complete (Stage160-1 / b)")
        print("[client] session_id:", r.session_id, " epoch:", r.epoch, " key_len:", len(r.session_key))
    except Exception as e:
        print("[client] error:", e)
    finally:
        await io.close()
        print("[client] closed")


if __name__ == "__main__":
    asyncio.run(main())
