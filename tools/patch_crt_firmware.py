#!/usr/bin/env python3
"""Extend the SDK v0.50 CRT firmware switch for PS5 14.23, 14.40 and 14.42.

SDK v0.50 links crt1.o with a firmware switch ending in:

    cmp ebx, 0x14200000 ; je common
    cmp ebx, 0x14220000 ; je common
    jmp unsupported

13.xx/14.00/14.10 are handled by earlier branches. On 14.23/14.40/14.42 this
tail falls into the unsupported path and the payload dies before main().

Two encodings are produced depending on optimization/register allocation:
  * `cmp ebx, imm32`    -> 81 fb ...  (installer ELF)
  * `cmp r14d, imm32`   -> 41 81 fe ...  (elfldr.elf outer + embedded ELFs)

Replace the tail with a masked check that keeps 14.20/14.22/14.23 and
14.40/14.42 on the common path. The mask also accepts 14.21/14.41/14.43, which
do not exist as retail firmware and are harmless for CRT initialization.

Usage: patch_crt_firmware.py FILE [FILE...]
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

# cmp ebx, 0x14200000; je rel32
CMP_1420_JE = bytes.fromhex("81fb000020140f84")
# Already patched (ebx variant): mov eax,ebx; and eax,0xfff0ffff; sub eax,0x14200000;
# test eax,0xffdfffff; je rel32; jmp rel32; nop
NEW_SIG = bytes.fromhex("89d825fffff0ff2d00002014a9ffffdfff0f84")

# cmp r14d, 0x14200000; je rel32  (elfldr.elf / bootstrap / socksrv)
CMP_R14D_1420_JE = bytes.fromhex("4181fe000020140f84")
# Already patched (r14d variant): mov eax,r14d; and eax,0xfff0ffff;
# sub eax,0x14200000; test eax,0xffdfffff; je rel32; jmp rel32; nop
NEW_R14D_SIG = bytes.fromhex("4489f025fffff0ff2d00002014a9ffffdfff0f84")


def _patch_site(data: bytearray, start: int, tail_len: int, prefix: bytes,
                target: int, default: int) -> None:
    new = bytearray()
    new += prefix                             # mov eax, ebx/r14d
    new += bytes.fromhex("25fffff0ff")        # and eax, 0xfff0ffff
    new += bytes.fromhex("2d00002014")        # sub eax, 0x14200000
    new += bytes.fromhex("a9ffffdfff")        # test eax, 0xffdfffff
    je_at = start + len(new)
    new += bytes.fromhex("0f84") + struct.pack("<i", target - (je_at + 6))
    jmp_at = start + len(new)
    new += bytes([0xE9]) + struct.pack("<i", default - (jmp_at + 5))
    if len(new) > tail_len:
        raise ValueError("patched tail does not fit the window")
    new += b"\x90" * (tail_len - len(new))
    data[start:start + tail_len] = new


def _patch_ebx(data: bytearray) -> int:
    patched = 0
    idx = 0
    while True:
        start = data.find(CMP_1420_JE, idx)
        if start < 0:
            break
        end = start + 29
        if end > len(data):
            break
        if data[start + 12:start + 16] != bytes.fromhex("81fb0000"):
            idx = start + 1
            continue
        if data[start + 16:start + 18] != bytes.fromhex("2214"):
            idx = start + 1
            continue
        if data[start + 18:start + 20] != bytes.fromhex("0f84") or data[start + 24] != 0xE9:
            idx = start + 1
            continue
        rel1 = struct.unpack_from("<i", data, start + 8)[0]
        rel2 = struct.unpack_from("<i", data, start + 20)[0]
        rel3 = struct.unpack_from("<i", data, start + 25)[0]
        target1 = start + 12 + rel1
        target2 = start + 24 + rel2
        default = start + 29 + rel3
        if target1 != target2:
            idx = start + 1
            continue
        _patch_site(data, start, 29, bytes.fromhex("89d8"), target1, default)
        patched += 1
        idx = end
    return patched


def _patch_r14d(data: bytearray) -> int:
    patched = 0
    idx = 0
    while True:
        start = data.find(CMP_R14D_1420_JE, idx)
        if start < 0:
            break
        end = start + 44
        if end > len(data):
            break
        # Three 13-byte cmp r14d,imm32;je blocks followed by e9 rel32.
        sig = [
            (0, bytes.fromhex("4181fe000020140f84")),
            (13, bytes.fromhex("4181fe000022140f84")),
            (26, bytes.fromhex("4181fe000023140f84")),
        ]
        if any(data[start + off:start + off + len(b)] != b for off, b in sig):
            idx = start + 1
            continue
        if data[start + 39] != 0xE9:
            idx = start + 1
            continue
        targets = []
        for off in (0, 13, 26):
            rel = struct.unpack_from("<i", data, start + off + 9)[0]
            targets.append(start + off + 13 + rel)
        default = start + 44 + struct.unpack_from("<i", data, start + 40)[0]
        if len(set(targets)) != 1:
            idx = start + 1
            continue
        _patch_site(data, start, 44, bytes.fromhex("4489f0"), targets[0], default)
        patched += 1
        idx = end
    return patched


def patch_file(path: Path) -> int:
    data = bytearray(path.read_bytes())
    patched = _patch_ebx(data) + _patch_r14d(data)

    if patched == 0:
        if data.count(NEW_SIG) == 0 and data.count(NEW_R14D_SIG) == 0:
            raise ValueError(f"CRT firmware switch pattern not found in {path}")
    else:
        path.write_bytes(data)
    return patched


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    rc = 0
    for arg in argv[1:]:
        path = Path(arg)
        try:
            patched = patch_file(path)
        except (OSError, ValueError) as exc:
            print(f"[-] {path}: {exc}", file=sys.stderr)
            rc = 1
            continue
        if patched:
            print(f"[+] patched {patched} CRT firmware switch site(s) for 14.23/14.40/14.42 in {path}")
        else:
            print(f"[=] CRT firmware switch already patched: {path}")
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv))
