# MIT License © 2025 Motohiro Suzuki
"""
transport/io_async.py

Stage160:
- Still uses MessageFrame, but MessageFrame is now versioned wire (QSP0 + version).
- Handshake helpers send/recv raw payload bytes (payload itself is Stage160-1 TLV).
"""

from __future__ import annotations

import asyncio

from transport.message_frame import MessageFrame, FT_HANDSHAKE


class AsyncFrameIO:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._r = reader
        self._w = writer
        self._closed = False

    async def read_frame(self) -> MessageFrame | None:
        return await MessageFrame.read_from(self._r)

    async def write_frame(self, frame: MessageFrame) -> None:
        if self._closed:
            return
        self._w.write(frame.to_bytes())
        await self._w.drain()

    # -------------------------
    # Handshake helpers
    # -------------------------
    async def send_handshake(self, payload: bytes) -> None:
        f = MessageFrame(
            frame_type=FT_HANDSHAKE,
            flags=0,
            session_id=0,
            epoch=0,
            seq=0,
            payload=bytes(payload),
        )
        await self.write_frame(f)

    async def recv_handshake(self) -> bytes:
        while True:
            f = await self.read_frame()
            if f is None:
                raise ConnectionError("connection closed while waiting handshake")
            if f.frame_type != FT_HANDSHAKE:
                continue
            return bytes(f.payload)

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._w.close()
            await self._w.wait_closed()
        except Exception:
            pass


async def open_connection(host: str, port: int) -> AsyncFrameIO:
    reader, writer = await asyncio.open_connection(host, port)
    return AsyncFrameIO(reader, writer)


async def open_client(host: str, port: int) -> AsyncFrameIO:
    return await open_connection(host, port)
