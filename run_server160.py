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


async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    io = AsyncFrameIO(reader, writer)
    core = ProtocolCore(make_config())

    try:
        print("[server] client connected")
        r = await core.server_handshake(io)
        print("[server] handshake complete (Stage160-1 / b)")
        print("[server] session_id:", r.session_id, " epoch:", r.epoch, " key_len:", len(r.session_key))
    except Exception as e:
        print("[server] handshake failed:", e)
    finally:
        await io.close()
        print("[server] connection closed")


async def main():
    server = await asyncio.start_server(handle_client, host="127.0.0.1", port=9000)
    addr = server.sockets[0].getsockname()
    print(f"[server] listening on {addr} (Stage160-1 / b)")

    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
