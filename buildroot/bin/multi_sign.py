#!/usr/bin/env python3
"""Append the MULTI firmware signature to a .bin, from the .multi_sig section of its .elf.

    multi_sign.py <firmware.elf> <firmware.bin>

The firmware builds its 24-character signature at compile time (Multiprotocol/Binary_Signature.ino)
and keeps it in the non-allocated ELF section ".multi_sig", which objcopy leaves out of the .bin.
This reads that section and appends it to the .bin, the way the board package's do_version did
from the pre-processor output. A signature already at the end of the .bin (e.g. a wrong one from
an older do_version) is replaced. Standard library only: runs on Windows, Linux and macOS.
"""
import re
import struct
import sys

SECTION = b".multi_sig"
SIGNATURE = re.compile(rb"multi-x[0-9a-f]{8}-[0-9]{8}")
SIG_LEN = 24


def read_section(elf_path, name):
    with open(elf_path, "rb") as f:
        elf = f.read()
    if elf[:4] != b"\x7fELF" or elf[4] != 1 or elf[5] != 1:
        sys.exit(f"{elf_path}: not a 32-bit little-endian ELF file")
    e_shoff, = struct.unpack_from("<I", elf, 0x20)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf, 0x2E)

    def header(i):
        # sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size
        return struct.unpack_from("<IIIIII", elf, e_shoff + i * e_shentsize)

    names_offset = header(e_shstrndx)[4]
    for i in range(e_shnum):
        sh_name, _, _, _, sh_offset, sh_size = header(i)
        start = names_offset + sh_name
        if elf[start:elf.index(b"\0", start)] == name:
            return elf[sh_offset:sh_offset + sh_size]
    return None


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__.strip().splitlines()[2].strip())
    elf_path, bin_path = sys.argv[1], sys.argv[2]

    sig = read_section(elf_path, SECTION)
    if sig is None:
        sys.exit(f"{elf_path}: no {SECTION.decode()} section, so no signature to append")
    if not SIGNATURE.fullmatch(sig):
        sys.exit(f"{elf_path}: {SECTION.decode()} doesn't hold a valid signature: {sig!r}")

    with open(bin_path, "rb") as f:
        image = f.read()
    if SIGNATURE.fullmatch(image[-SIG_LEN:]):
        image = image[:-SIG_LEN]
    with open(bin_path, "wb") as f:
        f.write(image + sig)
    print(f"Signature: {sig.decode()}")


if __name__ == "__main__":
    main()
