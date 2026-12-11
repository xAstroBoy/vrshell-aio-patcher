#!/usr/bin/env python3
"""libq.py — quick queries against one libshell build (uses libmatch.Lib).

    python libq.py <libshell.so> CMD ARG [CMD ARG ...]

  dis   VA[:N]      disassemble N insns (default 24) at VA, annotating calls and string refs
  fn    VA          disassemble the whole function containing VA (capped at 400 insns)
  xref  VA          every BL / B / ADRP+ADD / relocated pointer that targets VA
  str   SUBSTR      functions referencing a string literal containing SUBSTR
  vt    SUBSTR      vtables whose typeinfo name contains SUBSTR
  bytes HEX         exact byte search in code (spaces allowed, ?? = wildcard byte)
"""
import struct
import sys

import capstone
import numpy as np

import libmatch

MD = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)


def annotate(lib, va, w, prev):
    if (w & 0x7C000000) == 0x14000000:
        imm = w & 0x03FFFFFF
        if imm & 0x02000000: imm -= 0x04000000
        t = va + imm * 4
        ss = sorted(lib.f2s.get(t, ()), key=len, reverse=True)
        return "  ; -> %#x %s" % (t, repr(ss[0][:50]) if ss else "")
    if prev is not None and (prev & 0x9F000000) == 0x90000000 and (w & 0xFFC00000) == 0x91000000:
        imm = (((prev >> 5) & 0x7FFFF) << 2) | ((prev >> 29) & 3)
        if imm & (1 << 20): imm -= 1 << 21
        t = ((va - 4) & ~0xFFF) + (imm << 12) + ((w >> 10) & 0xFFF)
        s = lib.cstr(t) if t < lib.text_lo else None
        return "  ; %#x %s" % (t, repr(s[:70]) if s else "")
    return ""


def dis(lib, va, n):
    o = lib.v2o(va)
    ws = struct.unpack_from("<%dI" % n, lib.data, o)
    prev = None
    for i, w in enumerate(ws):
        a = va + i * 4
        ins = next(MD.disasm(struct.pack("<I", w), a), None)
        txt = "%-7s %s" % (ins.mnemonic, ins.op_str) if ins else ".word"
        mark = ">" if a in lib.callers or int(np.searchsorted(lib.starts, a)) < len(lib.starts) and lib.starts[int(np.searchsorted(lib.starts, a))] == a else " "
        print(" %s%08x  %08x  %s%s" % (mark, a, w, txt, annotate(lib, a, w, prev)))
        prev = w


def xref(lib, va):
    w = lib.w
    pcs = lib.text_lo + np.arange(len(w), dtype=np.int64) * 4
    br = (w & 0x7C000000) == 0x14000000
    imm = (w & 0x03FFFFFF).astype(np.int64)
    imm = np.where(imm & 0x02000000, imm - 0x04000000, imm)
    hit = np.nonzero(br & (pcs + imm * 4 == va))[0]
    for i in hit.tolist():
        a = lib.text_lo + i * 4
        print("  %s from %#x (func %#x)" % ("BL" if w[i] >> 31 else "B ", a, lib.func(a)))
    for loc in lib.by_val.get(va, ()):
        print("  PTR at %#x  %s" % (loc, lib.slot_of.get(va, "")))
    a_, b_ = w[:-1], w[1:]
    pair = ((a_ & 0x9F000000) == 0x90000000) & ((b_ & 0xFFC00000) == 0x91000000)
    idx = np.nonzero(pair)[0]
    aw = a_[idx].astype(np.int64)
    im = (((aw >> 5) & 0x7FFFF) << 2) | ((aw >> 29) & 3)
    im = np.where(im & (1 << 20), im - (1 << 21), im)
    pc = lib.text_lo + idx.astype(np.int64) * 4
    tgt = (pc & ~0xFFF) + (im << 12) + ((b_[idx].astype(np.int64) >> 10) & 0xFFF)
    for p in pc[tgt == va].tolist():
        print("  ADRP+ADD at %#x (func %#x)" % (p, lib.func(p)))


def main():
    if len(sys.argv) < 4:
        print(__doc__); return 2
    lib = libmatch.Lib(sys.argv[1])
    args = sys.argv[2:]
    for cmd, arg in zip(args[0::2], args[1::2]):
        print("\n## %s %s" % (cmd, arg))
        if cmd == "dis":
            va, _, n = arg.partition(":")
            dis(lib, int(va, 16), int(n or 24))
        elif cmd == "fn":
            f = lib.func(int(arg, 16))
            dis(lib, f, min(400, (lib.func_end(f) - f) // 4))
        elif cmd == "xref":
            xref(lib, int(arg, 16))
        elif cmd == "str":
            for s, fs in lib.s2f.items():
                if arg in s:
                    print("  %-90r %s" % (s[:90], " ".join("%#x" % f for f in sorted(fs)[:8])))
        elif cmd == "vt":
            for name, vts in lib.vt.items():
                if arg in name:
                    for k, slots in enumerate(vts):
                        print("  %s vt#%d: %s" % (name, k, " ".join("%d:%#x" % (i, v) for i, v in enumerate(slots[:40]))))
        elif cmd == "regs":                       # regs VA:REG[,REG..] -> memory offsets used off each base reg
            va, _, regs = arg.partition(":")
            f = lib.func(int(va, 16)); n = (lib.func_end(f) - f) // 4
            code = lib.data[lib.v2o(f):lib.v2o(f) + n * 4]
            MD.detail = True
            use = {r: {} for r in regs.split(",")}
            for ins in MD.disasm(code, f):
                for op in ins.operands:
                    if op.type == capstone.arm64.ARM64_OP_MEM:
                        r = ins.reg_name(op.mem.base)
                        if r in use:
                            use[r].setdefault(op.mem.disp, []).append(ins.mnemonic)
            MD.detail = False
            for r, d in use.items():
                print("  %s: %s" % (r, " ".join("%#x(%s)" % (k, "/".join(sorted(set(v)))) for k, v in sorted(d.items()))))
        elif cmd == "bytes":
            pat, mask = bytearray(), bytearray()
            for t in arg.split():
                if t.startswith("?"): pat.append(0); mask.append(0)
                else: pat.append(int(t, 16)); mask.append(0xFF)
            d = np.frombuffer(lib.data, dtype=np.uint8, count=lib.code_hi - lib.text_lo, offset=lib.text_lo)
            ok = np.ones(len(d) - len(pat) + 1, dtype=bool)
            for i, (p, m) in enumerate(zip(pat, mask)):
                if m: ok &= d[i:i + len(ok)] == p
            for i in np.nonzero(ok)[0][:20].tolist():
                print("  %#x (func %#x)" % (lib.text_lo + i, lib.func(lib.text_lo + i)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
