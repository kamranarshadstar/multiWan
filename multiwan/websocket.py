"""Minimal, strict WebSocket server side (RFC 6455) on the standard library.

Only what the Web UI needs: text messages (JSON), ping/pong, close. Client frames must be
masked; fragmented messages are reassembled; messages over ``max_size`` close the
connection (1009). Writes are serialised with a lock so several threads may send.
"""

from __future__ import annotations

import base64
import hashlib
import struct
import threading
from typing import Optional, Tuple

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
OP_CONT, OP_TEXT, OP_BINARY, OP_CLOSE, OP_PING, OP_PONG = 0x0, 0x1, 0x2, 0x8, 0x9, 0xA


class WsClosed(Exception):
    """The peer closed the connection, or it broke. ``code`` is the close code to log."""

    def __init__(self, code: int = 1006, reason: str = ""):
        super().__init__(f"{code} {reason}".strip())
        self.code, self.reason = code, reason


def accept_key(key: str) -> str:
    return base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()


def valid_client_key(key: str) -> bool:
    try:
        return len(base64.b64decode(key, validate=True)) == 16
    except (ValueError, TypeError):
        return False


def encode_frame(opcode: int, payload: bytes, fin: bool = True, mask: Optional[bytes] = None) -> bytes:
    """One frame. Servers send unmasked; ``mask`` is for tests acting as a browser."""
    head = bytes([(0x80 if fin else 0) | opcode])
    n = len(payload)
    mbit = 0x80 if mask else 0
    if n < 126:
        head += bytes([mbit | n])
    elif n < 65536:
        head += bytes([mbit | 126]) + struct.pack(">H", n)
    else:
        head += bytes([mbit | 127]) + struct.pack(">Q", n)
    if mask:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        head += mask
    return head + payload


def _unmask(data: bytes, mask: bytes) -> bytes:
    if not data:
        return data
    # XOR with the 4-byte mask, fast: as one big integer
    m = (mask * (len(data) // 4 + 1))[:len(data)]
    return (int.from_bytes(data, "big") ^ int.from_bytes(m, "big")).to_bytes(len(data), "big")


class WebSocket:
    """A server-side connection over already-upgraded ``rfile``/``wfile`` streams."""

    def __init__(self, rfile, wfile, max_size: int = 64 * 1024, require_mask: bool = True):
        self.rfile, self.wfile = rfile, wfile
        self.max_size = max_size
        self.require_mask = require_mask
        self.lock = threading.Lock()
        self.closed = False

    # --- reading
    def _read(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = self.rfile.read(n - len(buf))
            if not chunk:
                raise WsClosed(1006, "connection lost")
            buf += chunk
        return buf

    def read_frame(self) -> Tuple[bool, int, bytes]:
        b1, b2 = self._read(2)
        fin, rsv, opcode = bool(b1 & 0x80), b1 & 0x70, b1 & 0x0F
        masked, n = bool(b2 & 0x80), b2 & 0x7F
        if rsv:
            raise WsClosed(1002, "reserved bits set")
        if self.require_mask and not masked:
            raise WsClosed(1002, "client frames must be masked")
        if n == 126:
            n = struct.unpack(">H", self._read(2))[0]
        elif n == 127:
            n = struct.unpack(">Q", self._read(8))[0]
        if opcode >= 0x8 and (n > 125 or not fin):
            raise WsClosed(1002, "bad control frame")
        if n > self.max_size:
            raise WsClosed(1009, "message too big")
        mask = self._read(4) if masked else b""
        data = self._read(n)
        return fin, opcode, _unmask(data, mask) if masked else data

    def recv(self) -> str:
        """Next text message. Answers pings; raises WsClosed on close or error."""
        parts, kind = [], None
        size = 0
        while True:
            fin, op, data = self.read_frame()
            if op == OP_PING:
                self.send_frame(OP_PONG, data)
                continue
            if op == OP_PONG:
                continue
            if op == OP_CLOSE:
                code = struct.unpack(">H", data[:2])[0] if len(data) >= 2 else 1005
                self.close(1000 if code in (1000, 1001, 1005) else code)
                raise WsClosed(code, data[2:].decode("utf-8", "replace"))
            if op in (OP_TEXT, OP_BINARY):
                if kind is not None:
                    raise WsClosed(1002, "new message inside a fragmented one")
                kind = op
            elif op == OP_CONT:
                if kind is None:
                    raise WsClosed(1002, "continuation without a message")
            else:
                raise WsClosed(1002, f"unknown opcode {op}")
            size += len(data)
            if size > self.max_size:
                raise WsClosed(1009, "message too big")
            parts.append(data)
            if fin:
                if kind != OP_TEXT:
                    raise WsClosed(1003, "only text messages are accepted")
                try:
                    return b"".join(parts).decode("utf-8")
                except UnicodeDecodeError:
                    raise WsClosed(1007, "invalid UTF-8") from None

    # --- writing
    def send_frame(self, opcode: int, payload: bytes) -> None:
        with self.lock:
            if self.closed and opcode != OP_CLOSE:
                raise WsClosed(1006, "already closed")
            try:
                self.wfile.write(encode_frame(opcode, payload))
                if hasattr(self.wfile, "flush"):
                    self.wfile.flush()
            except OSError as exc:
                self.closed = True
                raise WsClosed(1006, str(exc)) from None

    def send(self, text: str) -> None:
        self.send_frame(OP_TEXT, text.encode("utf-8"))

    def ping(self) -> None:
        self.send_frame(OP_PING, b"")

    def close(self, code: int = 1000, reason: str = "") -> None:
        if self.closed:
            return
        try:
            self.send_frame(OP_CLOSE, struct.pack(">H", code) + reason.encode()[:120])
        except WsClosed:
            pass
        self.closed = True
