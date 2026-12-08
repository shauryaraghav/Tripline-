"""Event model + frame codec. Everything is JSON-serialisable and hashable."""
from __future__ import annotations

import zlib
from dataclasses import asdict, dataclass

LINK_UP = "LINK_UP"
LINK_DOWN = "LINK_DOWN"
FRAME = "FRAME"
COMMAND = "COMMAND"
TICK = "TICK"

FTYPES = ("HELLO_ACK", "TELEM", "FAULT")


def checksum(seq: int, ftype: str, payload: bytes) -> int:
    """16-bit checksum over seq, frame type and payload."""
    data = seq.to_bytes(4, "big") + ftype.encode() + b"\x00" + payload
    return zlib.crc32(data) & 0xFFFF


@dataclass(frozen=True)
class Event:
    kind: str
    ftype: str = ""
    seq: int = 0
    payload: str = ""  # hex
    crc: int = 0
    cmd: str = ""
    dt: int = 0  # ms, TICK only

    def crc_ok(self) -> bool:
        return self.crc == checksum(self.seq, self.ftype, bytes.fromhex(self.payload))

    def to_dict(self) -> dict:
        return {k: v for k, v in asdict(self).items() if k == "kind" or v not in ("", 0)}

    @staticmethod
    def from_dict(d: dict) -> "Event":
        return Event(**d)


def link_up() -> Event:
    return Event(LINK_UP)


def link_down() -> Event:
    return Event(LINK_DOWN)


def tick(dt: int) -> Event:
    return Event(TICK, dt=dt)


def command(cmd: str) -> Event:
    return Event(COMMAND, cmd=cmd)


def frame(ftype: str, seq: int, payload: bytes = b"") -> Event:
    return Event(FRAME, ftype=ftype, seq=seq, payload=payload.hex(),
                 crc=checksum(seq, ftype, payload))
