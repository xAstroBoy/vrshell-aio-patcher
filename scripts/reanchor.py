#!/usr/bin/env python3
"""reanchor.py — port the AIO patcher's libshell anchors from one VrShell build to the next.

    python reanchor.py <ref libshell.so> <new libshell.so> [--sigs] [--port NAME=0xVADDR ...]

  --sigs   check every self-locating byte signature the patcher scans for (hit count + vaddr)
           in BOTH libraries.
  --port   port a function / code site known in <ref> (virtual address = the `base + 0x...`
           value used in the sources) to <new>: builds a masked structural signature (branch,
           ADRP and literal displacements zeroed) and grows it until it is unique in <new>.

All addresses are ELF virtual addresses, which is what `g_base + OFF` means at runtime
(g_base = load bias).
"""
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

MD = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)


class Lib:
    def __init__(self, path):
        self.path = path
        with open(path, "rb") as f:
            self.data = f.read()
        self.segs = []  # (vaddr, offset, filesz, exec)
        with open(path, "rb") as f:
            for s in ELFFile(f).iter_segments():
                if s["p_type"] == "PT_LOAD":
                    self.segs.append((s["p_vaddr"], s["p_offset"], s["p_filesz"], bool(s["p_flags"] & 1)))
        self.exec = [s for s in self.segs if s[3]]

    def v2o(self, va):
        for v, o, n, _ in self.segs:
            if v <= va < v + n:
                return o + (va - v)
        return None

    def o2v(self, off):
        for v, o, n, _ in self.segs:
            if o <= off < o + n:
                return v + (off - o)
        return None

    def words(self, va, n):
        o = self.v2o(va)
        if o is None:
            return None
        return list(struct.unpack_from("<%dI" % n, self.data, o))

    def scan_bytes(self, pat, mask=None, limit=64):
        """All vaddrs in exec segments matching pat (mask: bytes, 0 = wildcard)."""
        hits = []
        if mask is None or all(m == 0xFF for m in mask):
            for v, o, n, _ in self.exec:
                i = self.data.find(pat, o, o + n)
                while i != -1 and len(hits) < limit:
                    hits.append(v + (i - o))
                    i = self.data.find(pat, i + 1, o + n)
            return hits
        # anchor on the longest fully-fixed run
        best, cur, start = (0, 0), 0, 0
        for i, m in enumerate(mask):
            if m == 0xFF:
                if cur == 0:
                    start = i
                cur += 1
                if cur > best[1]:
                    best = (start, cur)
            else:
                cur = 0
        a, ln = best
        key = pat[a:a + ln]
        for v, o, n, _ in self.exec:
            i = self.data.find(key, o + a, o + n)
            while i != -1 and len(hits) < limit:
                s = i - a
                if s >= o and s + len(pat) <= o + n and all(
                        (mask[k] == 0) or self.data[s + k] == pat[k] for k in range(len(pat))):
                    hits.append(v + (s - o))
                i = self.data.find(key, i + 1, o + n)
        return hits


def insn_mask(w):
    """Mask of bits that are position-INDEPENDENT for instruction word w."""
    if (w & 0x7C000000) == 0x14000000:      # B / BL
        return 0xFC000000
    if (w & 0x1F000000) == 0x10000000:      # ADR / ADRP
        return 0x9F00001F
    if (w & 0xFF000010) == 0x54000000:      # B.cond
        return 0xFF00001F
    if (w & 0x7E000000) == 0x34000000:      # CBZ / CBNZ
        return 0xFF00001F
    if (w & 0x7E000000) == 0x36000000:      # TBZ / TBNZ
        return 0xFFF8001F
    if (w & 0x3B000000) == 0x18000000:      # LDR literal
        return 0xFF00001F
    return 0xFFFFFFFF


def soft_mask(w, prev_adrp):
    """Like insn_mask, but also wildcards the page-offset imm12 of the ADD/LDR/STR that
    consumes an ADRP (data moved between builds)."""
    m = insn_mask(w)
    if prev_adrp and m == 0xFFFFFFFF:
        if (w & 0x7F800000) == 0x11000000 or (w & 0x3B000000) == 0x39000000:
            return 0xFFC003FF
    return m


def port(ref, new, va, max_words=48, min_words=6):
    """Find the site ref@va in new. Returns (list_of_hits, words_used, mode)."""
    ws = ref.words(va, max_words)
    if ws is None:
        return [], 0, "ref-unmapped"
    for soft in (False, True):
        masks, prev = [], False
        for w in ws:
            masks.append(soft_mask(w, prev) if soft else insn_mask(w))
            prev = (w & 0x9F000000) == 0x90000000
        last = []
        for n in range(min_words, max_words + 1, 2):
            pat = b"".join(struct.pack("<I", ws[i] & masks[i]) for i in range(n))
            msk = b"".join(struct.pack("<I", masks[i]) for i in range(n))
            hits = new.scan_bytes(pat, msk, limit=8)
            if not hits:
                break
            last = (hits, n)
            if len(hits) == 1:
                return hits, n, "soft" if soft else "exact"
        if last:
            return last[0], last[1], ("soft" if soft else "exact") + "-ambiguous"
    return [], 0, "miss"


def dis(lib, va, n=6):
    ws = lib.words(va, n)
    if ws is None:
        return "   <unmapped>"
    out = []
    code = struct.pack("<%dI" % n, *ws)
    for i in MD.disasm(code, va):
        out.append("   %08x  %08x  %-7s %s" % (i.address, struct.unpack("<I", i.bytes)[0], i.mnemonic, i.op_str))
    return "\n".join(out)


def parse_sig(s):
    pat, mask = bytearray(), bytearray()
    for t in s.split():
        if t.startswith("?"):
            pat.append(0); mask.append(0)
        else:
            pat.append(int(t, 16)); mask.append(0xFF)
    return bytes(pat), bytes(mask)


# Self-locating signatures the patcher scans for at runtime (name -> pattern string).
# Keep in step with src/features/aio.cpp. Every one of these must report exactly 1 hit on a
# build for the feature that uses it to arm there.
SIGS = {
    "kFarFnSig":       "ff 83 01 d1 fd 7b 04 a9 f4 4f 05 a9 fd 03 01 91 54 d0 3b d5 88 16 40 f9 a8 83 1f f8 "
                       "08 ?? 40 b9 09 ?? 40 f9 08 79 1f 12 08 ?? 00 b9",
    "kLocoSig":        "?? c0 40 f9 ?? ?? ?? b4 ?? c8 40 f9 ?? 03 01 aa ?? ?? ?? b4 ?? d6 40 f9 03 ?? 00 f9",
    "kMoveSig":        "61 1a c0 3d 1f 01 00 79 68 ce 40 f9 7f 42 02 b9",
    "kHpiFnSig":       "28 84 41 39 1f 05 00 71 41 01 00 54 28 c0 40 79 29 2c 40 f9 08 40 1e 79",
    "kInitAssetSig":   "fd 7b ba a9 fc 6f 01 a9 fd 03 00 91 fa 67 02 a9 f8 5f 03 a9 f6 57 04 a9 f4 4f 05 a9 ff ?? ?? d1 "
                       "?? d0 3b d5 ?? ?? 40 f9 a8 83 1e f8 28 00 40 f9 e6 6b 00 f9 ?? ?? 00 b5 f3 03 1f 2a ?? 1f 80 52",
    "kTpSig":          "e8 16 40 f9 a8 83 1d f8 ?? ?? ?? ?? ?? ?? 40 f9 ?? ?? 00 b4 f6 03 00 aa",
    "kLogSig":         "fd 7b be a9 f3 0b 00 f9 fd 03 00 91 ?? ?? ?? 90 08 01 2d 91",
    "kImguiSig":       "fd 7b bd a9 f5 0b 00 f9 f4 4f 02 a9 fd 03 00 91 ca ad 8e 52 ?? ?? ?? 90 ?? ?? ?? 91 ?? ?? ?? 90 ?? ?? ?? 91 09 01 80 52",
}


def main():
    if len(sys.argv) < 3:
        print(__doc__); return 2
    ref, new = Lib(sys.argv[1]), Lib(sys.argv[2])
    args = sys.argv[3:]
    for lib, tag in ((ref, "REF"), (new, "NEW")):
        print("%s %s  exec segs: %s" % (tag, lib.path, ", ".join(
            "va %#x off %#x sz %#x" % (v, o, n) for v, o, n, _ in lib.exec)))
    if "--sigs" in args:
        print("\n== self-locating signatures ==")
        for name, s in SIGS.items():
            pat, mask = parse_sig(s)
            r, n = ref.scan_bytes(pat, mask), new.scan_bytes(pat, mask)
            print("%-18s ref %2d %-28s new %2d %s" % (
                name, len(r), ",".join("%#x" % x for x in r[:3]), len(n), ",".join("%#x" % x for x in n[:4])))
    it = iter(args)
    for a in it:
        if a != "--port":
            continue
        for spec in it:
            if spec.startswith("--"):
                break
            name, _, addr = spec.partition("=")
            va = int(addr, 16)
            hits, n, mode = port(ref, new, va)
            print("\n== %s  ref %#x -> %s  [%s, %d insns]" % (
                name, va, ",".join("%#x" % h for h in hits) or "MISS", mode, n))
            print("  ref:"); print(dis(ref, va))
            for h in hits[:2]:
                print("  new:"); print(dis(new, h))
    return 0


if __name__ == "__main__":
    sys.exit(main())
