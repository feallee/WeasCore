# Copyright (C) weas.top team. All rights reserved.

"""Locate instructions touching a CSR in docs/vmlinux and disassemble around them.

Usage: python scripts/findcsr.py docs/vmlinux 0x51f [0x51e ...]
"""
import struct
import sys

import capstone


def load(path):
    data = open(path, "rb").read()
    phoff = struct.unpack_from("<Q", data, 0x20)[0]
    phentsize = struct.unpack_from("<H", data, 0x36)[0]
    phnum = struct.unpack_from("<H", data, 0x38)[0]
    segs = []
    for i in range(phnum):
        o = phoff + i * phentsize
        p_type = struct.unpack_from("<I", data, o)[0]
        if p_type != 1:
            continue
        p_offset, p_vaddr, _paddr, p_filesz, _memsz = struct.unpack_from("<QQQQQ", data, o + 8)
        segs.append((p_offset, p_vaddr, p_filesz))
    return data, segs


def find_csr(data, segs, csr):
    hits = []
    for off, vaddr, size in segs:
        for i in range(0, size - 3, 2):
            insn = struct.unpack_from("<I", data, off + i)[0]
            if insn & 0x7F != 0x73:
                continue
            if (insn >> 20) & 0xFFF != csr:
                continue
            hits.append((vaddr + i, insn))
    return hits


def disasm_window(data, segs, addr, before=0x60, after=0x60):
    for off, vaddr, size in segs:
        if vaddr <= addr < vaddr + size:
            md = capstone.Cs(capstone.CS_ARCH_RISCV, capstone.CS_MODE_RISCV64)
            md.detail = False
            start = addr - before
            # Instruction boundaries vary (RVC); try every 2-byte start and keep
            # the stream that reaches `addr` exactly.
            for cand in range(start, addr + 1, 2):
                buf = data[off + (cand - vaddr): off + min(size, cand - vaddr + before + after)]
                out = list(md.disasm(buf, cand))
                addrs = [i.address for i in out]
                if addr in addrs:
                    for i in out:
                        mark = ">>" if i.address == addr else "  "
                        print(f"{mark} {i.address:#018x}: {i.bytes.hex():<10} {i.mnemonic} {i.op_str}")
                    return
            print("(disassembly not found)")
            return


def main():
    path = sys.argv[1]
    csrs = [int(a, 0) for a in sys.argv[2:]] or [0x51F]
    data, segs = load(path)
    for csr in csrs:
        hits = find_csr(data, segs, csr)
        print(f"== CSR 0x{csr:x}: {len(hits)} reference(s)")
        for addr, insn in hits:
            print(f"   {addr:#018x}  insn={insn:#010x}")
        for addr, _ in hits:
            print(f"--- context around {addr:#018x}")
            disasm_window(data, segs, addr)


if __name__ == "__main__":
    main()
