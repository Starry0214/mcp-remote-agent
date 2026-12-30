"""Minimal pure-stdlib RFC 6455 WebSocket codec for asyncio streams."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import struct
from typing import Optional, Tuple

WS_MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

OPCODE_CONT = 0x0
OPCODE_TEXT = 0x1
OPCODE_BINARY = 0x2
OPCODE_CLOSE = 0x8
OPCODE_PING = 0x9
OPCODE_PONG = 0xA


class WebSocketClosed(Exception):
    def __init__(self, code: int = 1000, reason: str = "") -> None:
        super().__init__(f"WebSocket closed ({code}): {reason}")
        self.code = code
        self.reason = reason


class WebSocketProtocolError(Exception):
    pass


def compute_accept_key(client_key: str) -> str:
    digest = hashlib.sha1((client_key.strip() + WS_MAGIC).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def encode_frame(opcode: int, payload: bytes, mask: bool = False) -> bytes:
    fin_opcode = 0x80 | (opcode & 0x0F)
    length = len(payload)
    mask_bit = 0x80 if mask else 0x00
    header = bytearray([fin_opcode])
    if length < 126:
        header.append(mask_bit | length)
    elif length < 65536:
        header.append(mask_bit | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(mask_bit | 127)
        header.extend(struct.pack("!Q", length))
    if mask:
        mask_key = os.urandom(4)
        header.extend(mask_key)
        masked = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
        return bytes(header) + masked
    return bytes(header) + payload


async def read_frame(
    reader: asyncio.StreamReader,
    max_frame_bytes: int = 4 * 1024 * 1024,
) -> Tuple[bool, int, bytes]:
    """Read one RFC 6455 frame. Returns (fin, opcode, payload)."""
    try:
        first_two = await reader.readexactly(2)
    except asyncio.IncompleteReadError as exc:
        raise WebSocketClosed(1006, "unexpected EOF") from exc

    b0, b1 = first_two[0], first_two[1]
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    length = b1 & 0x7F

    if length == 126:
        ext = await reader.readexactly(2)
        length = struct.unpack("!H", ext)[0]
    elif length == 127:
        ext = await reader.readexactly(8)
        length = struct.unpack("!Q", ext)[0]

    if length > max_frame_bytes:
        raise WebSocketProtocolError(f"Frame exceeds max_frame_bytes ({length} > {max_frame_bytes})")

    mask_key = await reader.readexactly(4) if masked else b""
    payload = await reader.readexactly(length) if length > 0 else b""
    if masked:
        payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
    return fin, opcode, payload


class WebSocketConnection:
    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        is_client: bool = False,
        max_frame_bytes: int = 4 * 1024 * 1024,
    ) -> None:
        self.reader = reader
        self.writer = writer
        self.is_client = is_client
        self.max_frame_bytes = max_frame_bytes
        self.closed = False
        self._write_lock = asyncio.Lock()

    async def send_text(self, text: str) -> None:
        if self.closed:
            raise WebSocketClosed(1006, "already closed")
        data = text.encode("utf-8")
        frame = encode_frame(OPCODE_TEXT, data, mask=self.is_client)
        async with self._write_lock:
            self.writer.write(frame)
            await self.writer.drain()

    async def send_ping(self, payload: bytes = b"") -> None:
        if self.closed:
            return
        frame = encode_frame(OPCODE_PING, payload[:125], mask=self.is_client)
        async with self._write_lock:
            self.writer.write(frame)
            await self.writer.drain()

    async def send_pong(self, payload: bytes = b"") -> None:
        if self.closed:
            return
        frame = encode_frame(OPCODE_PONG, payload[:125], mask=self.is_client)
        async with self._write_lock:
            self.writer.write(frame)
            await self.writer.drain()

    async def close(self, code: int = 1000, reason: str = "") -> None:
        if self.closed:
            return
        self.closed = True
        try:
            payload = struct.pack("!H", code) + reason.encode("utf-8")[:123]
            frame = encode_frame(OPCODE_CLOSE, payload, mask=self.is_client)
            async with self._write_lock:
                self.writer.write(frame)
                await self.writer.drain()
        except Exception:
            pass
        try:
            self.writer.close()
            await self.writer.wait_closed()
        except Exception:
            pass

    async def recv_text(self) -> Optional[str]:
        """Receive a complete text message, handling fragmentation and ping/pong."""
        chunks: list[bytes] = []
        assembling = False
        total_len = 0
        while not self.closed:
            try:
                fin, opcode, payload = await read_frame(self.reader, self.max_frame_bytes)
            except asyncio.IncompleteReadError as exc:
                self.closed = True
                raise WebSocketClosed(1006, "incomplete frame") from exc

            if opcode == OPCODE_PING:
                await self.send_pong(payload)
                continue
            if opcode == OPCODE_PONG:
                continue
            if opcode == OPCODE_CLOSE:
                code = 1000
                reason = ""
                if len(payload) >= 2:
                    code = struct.unpack("!H", payload[:2])[0]
                    reason = payload[2:].decode("utf-8", errors="replace")
                await self.close(code, reason)
                raise WebSocketClosed(code, reason)

            if opcode == OPCODE_TEXT:
                if fin:
                    return payload.decode("utf-8")
                chunks = [payload]
                total_len = len(payload)
                assembling = True
            elif opcode == OPCODE_CONT and assembling:
                total_len += len(payload)
                if total_len > self.max_frame_bytes:
                    raise WebSocketProtocolError("Fragmented message exceeds max_frame_bytes")
                chunks.append(payload)
                if fin:
                    return b"".join(chunks).decode("utf-8")
            else:
                raise WebSocketProtocolError(f"Unsupported opcode: {opcode}")
        return None
