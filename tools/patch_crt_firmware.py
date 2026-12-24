#!/usr/bin/env python3
"""Extend the SDK v0.50 CRT firmware switch for PS5 14.23, 14.40 and 14.42.

SDK v0.50 links crt1.o with a firmware switch ending in:

    cmp ebx, 0x14200000 ; je common
    cmp ebx, 0x14220000 ; je common
    jmp unsupported

13.xx/14.00/14.10 are handled by earlier branches. On 14.23/14.40/14.42 this
tail falls into the unsupported path and the payload dies before main().

Replace the 29-byte tail with a masked check that keeps 14.20/14.22/14.23 and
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
# Already patched: mov eax,ebx; and eax,0xfff0ffff; sub eax,0x14200000;
# test eax,0xffdfffff; je rel32; jmp rel32; nop
NEW_SIG = bytes.fromhex("89d825fffff0ff2d00002014a9ffffdfff0f84")


def patch_file(path: Path) -> int:
    data = bytearray(path.read_bytes())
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

        new = bytearray()
        new += bytes.fromhex("89d8")              # mov eax, ebx
        new += bytes.fromhex("25fffff0ff")        # and eax, 0xfff0ffff
        new += bytes.fromhex("2d00002014")        # sub eax, 0x14200000
        new += bytes.fromhex("a9ffffdfff")        # test eax, 0xffdfffff
        je_at = start + len(new)
        new += bytes.fromhex("0f84") + struct.pack("<i", target1 - (je_at + 6))
        jmp_at = start + len(new)
        new += bytes([0xE9]) + struct.pack("<i", default - (jmp_at + 5))
        new += b"\x90" * (29 - len(new))
        if len(new) != 29:
            raise ValueError("patched tail does not fit the 29-byte window")
        data[start:end] = new
        patched += 1
        idx = end

    if patched == 0:
        if data.count(NEW_SIG) != 1:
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
