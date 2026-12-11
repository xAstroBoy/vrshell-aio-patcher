#!/usr/bin/env python3
"""libmatch.py — locate functions of one libshell build in another, without symbols.

    python libmatch.py <ref libshell.so> <new libshell.so> NAME=0xVADDR [NAME=0xVADDR ...]

For every reference address it reports the containing function and three independent ways of
finding the same function in the new build:

  * strings  — string literals the function references (ADRP+ADD), scored by rarity
  * vtable   — (class typeinfo name, slot) memberships, resolved through the new build's RTTI
  * callers  — callers that are themselves identifiable by strings, and the position of the
               call inside them

Function starts are inferred from BL targets and relocated code pointers (new builds ship no
.eh_frame_hdr), so the same method is used on both sides.
"""
import bisect
import struct
import sys
from collections import defaultdict

import numpy as np
from elftools.elf.elffile import ELFFile


def sleb(data, pos):
    r = 0; sh = 0
    while True:
        b = data[pos]; pos += 1
        r |= (b & 0x7F) << sh; sh += 7
        if not b & 0x80:
            if b & 0x40:
                r -= 1 << sh
            return r, pos


class Lib:
    def __init__(self, path):
        self.path = path
        with open(path, "rb") as f:
            self.data = f.read()
        with open(path, "rb") as f:
            e = ELFFile(f)
            self.segs = [(s["p_vaddr"], s["p_offset"], s["p_filesz"], s["p_flags"])
                         for s in e.iter_segments() if s["p_type"] == "PT_LOAD"]
            self.dyn = {}
            for s in e.iter_segments():
                if s["p_type"] == "PT_DYNAMIC":
                    for t in s.iter_tags():
                        self.dyn[t.entry.d_tag] = t.entry.d_val
            tx = e.get_section_by_name(".text")
            self.text_lo, self.text_hi = tx["sh_addr"], tx["sh_addr"] + tx["sh_size"]
            pl = e.get_section_by_name(".plt")
            self.code_hi = pl["sh_addr"] + pl["sh_size"] if pl else self.text_hi
        # .text is in the first PT_LOAD with vaddr == file offset
        self.w = np.frombuffer(self.data, dtype="<u4", count=(self.code_hi - self.text_lo) // 4, offset=self.text_lo)
        self._relocs()
        self._starts()
        self._strings()
        self._rtti()

    # ---- address helpers -------------------------------------------------------------------
    def v2o(self, va):
        for v, o, n, _ in self.segs:
            if v <= va < v + n:
                return o + (va - v)
        return None

    def u64(self, va):
        if va in self.rel:
            return self.rel[va]
        o = self.v2o(va)
        return struct.unpack_from("<Q", self.data, o)[0] if o is not None else None

    def cstr(self, va, maxlen=160):
        o = self.v2o(va)
        if o is None:
            return None
        end = self.data.find(b"\0", o, o + maxlen)
        if end == -1 or end - o < 4:
            return None
        s = self.data[o:end]
        if any(c < 0x20 and c not in (9, 10, 13) or c > 0x7E for c in s):
            return None
        return s.decode("ascii")

    # ---- relocations (Android packed RELA "APS2" + RELR) --------------------------------------
    def _relocs(self):
        rel = {}
        tag = self.dyn.get
        off, sz = tag("DT_ANDROID_RELA"), tag("DT_ANDROID_RELASZ")
        if off and self.data[off:off + 4] == b"APS2":
            d, p = self.data, off + 4
            n, p = sleb(d, p); r_off, p = sleb(d, p)
            addend = 0; done = 0
            while done < n:
                gsz, p = sleb(d, p); gfl, p = sleb(d, p)
                g_delta = g_info = 0
                if gfl & 2: g_delta, p = sleb(d, p)
                if gfl & 1: g_info, p = sleb(d, p)
                if (gfl & 8) and (gfl & 4):
                    x, p = sleb(d, p); addend += x
                elif not gfl & 8:
                    addend = 0
                for _ in range(gsz):
                    if gfl & 2: r_off += g_delta
                    else:
                        x, p = sleb(d, p); r_off += x
                    info = g_info
                    if not gfl & 1: info, p = sleb(d, p)
                    if (gfl & 8) and not (gfl & 4):
                        x, p = sleb(d, p); addend += x
                    if (info & 0xFFFFFFFF) == 1027:           # R_AARCH64_RELATIVE
                        rel[r_off] = addend & 0xFFFFFFFFFFFFFFFF
                done += gsz
        off, sz = tag("DT_ANDROID_RELR") or tag("DT_RELR"), tag("DT_ANDROID_RELRSZ") or tag("DT_RELRSZ")
        if off:
            base = 0
            for (ent,) in struct.iter_unpack("<Q", self.data[off:off + sz]):
                if ent & 1 == 0:
                    self._relr_add(rel, ent); base = ent + 8
                else:
                    bits = ent >> 1; a = base
                    while bits:
                        if bits & 1: self._relr_add(rel, a)
                        bits >>= 1; a += 8
                    base += 63 * 8
        self.rel = rel

    def _relr_add(self, rel, va):
        o = self.v2o(va)
        if o is not None:
            rel[va] = struct.unpack_from("<Q", self.data, o)[0]

    # ---- function starts + call graph ----------------------------------------------------------
    def _starts(self):
        w = self.w
        idx = np.nonzero((w & 0xFC000000) == 0x94000000)[0]           # BL
        imm = (w[idx] & 0x03FFFFFF).astype(np.int64)
        imm = np.where(imm & 0x02000000, imm - 0x04000000, imm)
        src = self.text_lo + idx.astype(np.int64) * 4
        dst = src + imm * 4
        ok = (dst >= self.text_lo) & (dst < self.code_hi)
        self.bl_src, self.bl_dst = src[ok], dst[ok]
        ptrs = np.array([v for v in self.rel.values() if self.text_lo <= v < self.text_hi and v % 4 == 0], dtype=np.int64)
        self.starts = np.unique(np.concatenate([self.bl_dst, ptrs, np.array([self.text_lo], dtype=np.int64)]))
        self.callers = defaultdict(list)                                # callee start -> [call site]
        order = np.argsort(self.bl_src)
        self.bl_src, self.bl_dst = self.bl_src[order], self.bl_dst[order]
        for s, d in zip(self.bl_src.tolist(), self.bl_dst.tolist()):
            self.callers[d].append(s)

    def func(self, va):
        i = int(np.searchsorted(self.starts, va, side="right")) - 1
        return int(self.starts[i])

    def func_end(self, start):
        i = int(np.searchsorted(self.starts, start, side="right"))
        return int(self.starts[i]) if i < len(self.starts) else self.code_hi

    def calls(self, start):
        """Ordered (site, target) BLs inside the function at start."""
        lo = int(np.searchsorted(self.bl_src, start)); hi = int(np.searchsorted(self.bl_src, self.func_end(start)))
        return list(zip(self.bl_src[lo:hi].tolist(), self.bl_dst[lo:hi].tolist()))

    # ---- string xrefs ---------------------------------------------------------------------
    def _strings(self):
        w = self.w
        a, b = w[:-1], w[1:]
        pair = ((a & 0x9F000000) == 0x90000000) & ((b & 0xFFC00000) == 0x91000000) & ((a & 31) == ((b >> 5) & 31))
        idx = np.nonzero(pair)[0]
        aw = a[idx].astype(np.int64)
        imm = (((aw >> 5) & 0x7FFFF) << 2) | ((aw >> 29) & 3)
        imm = np.where(imm & (1 << 20), imm - (1 << 21), imm)
        pc = self.text_lo + idx.astype(np.int64) * 4
        tgt = (pc & ~0xFFF) + (imm << 12) + ((b[idx].astype(np.int64) >> 10) & 0xFFF)
        self.f2s = defaultdict(set); self.s2f = defaultdict(set)
        cache = {}
        fidx = np.searchsorted(self.starts, pc, side="right") - 1
        for t, fi in zip(tgt.tolist(), fidx.tolist()):
            if t >= self.text_lo or t < 0:
                continue
            s = cache.get(t, 0)
            if s == 0:
                s = cache[t] = self.cstr(t)
            if s:
                f = int(self.starts[fi])
                self.f2s[f].add(s); self.s2f[s].add(f)

    # ---- RTTI: typeinfo name -> vtables -------------------------------------------------------
    def _rtti(self):
        by_val = defaultdict(list)
        for loc, val in self.rel.items():
            by_val[val].append(loc)
        self.by_val = by_val
        self.vt = {}            # typeinfo name -> list of vtables, each a list of slot values
        self.slot_of = defaultdict(list)   # func va -> [(name, vtable#, slot)]
        for val, locs in by_val.items():
            if val >= self.text_lo:
                continue
            o = self.v2o(val)
            if o is None:
                continue
            c = self.data[o]
            if not (0x30 <= c <= 0x39 or c in (0x4E, 0x53)):      # mangled type names start with digit / N / S
                continue
            name = self.cstr(val, 300)
            if not name:
                continue
            for nl in locs:                                        # nl = &typeinfo.name
                ti = nl - 8
                for vl in by_val.get(ti, ()):                      # vl = &vtable[-1] (typeinfo ptr)
                    if self.u64(vl - 8) != 0 and (vl - 8) in self.rel:
                        continue
                    slots = []
                    p = vl + 8
                    while True:
                        v = self.rel.get(p)
                        if v is None or not (self.text_lo <= v < self.code_hi):
                            break
                        slots.append(v); p += 8
                    if slots:
                        k = len(self.vt.setdefault(name, []))
                        self.vt[name].append(slots)
                        for i, v in enumerate(slots):
                            self.slot_of[v].append((name, k, i))


def score(ref, new, f):
    """Candidates in new for ref function f by shared strings -> [(score, shared, va)]."""
    S = ref.f2s.get(f, set())
    cand = defaultdict(float)
    for s in S:
        fs = new.s2f.get(s)
        if fs and len(fs) <= 40:
            for g in fs:
                cand[g] += 1.0 / len(fs)
    out = []
    for g, sc in cand.items():
        T = new.f2s[g]
        out.append((sc / (1 + 0.05 * len(S ^ T)), len(S & T), g))
    out.sort(reverse=True)
    return out


def report(ref, new, name, va):
    f = ref.func(va)
    print("\n=== %s  ref %#x  (func %#x +%#x, size %#x, %d calls)" % (
        name, va, f, va - f, ref.func_end(f) - f, len(ref.calls(f))))
    S = sorted(ref.f2s.get(f, ()), key=len, reverse=True)
    for s in S[:6]:
        print("    str %-3d %r" % (len(new.s2f.get(s, ())), s[:110]))
    for sc, sh, g in score(ref, new, f)[:3]:
        print("  STR-> new %#x  score %.2f shared %d/%d  size %#x calls %d" % (
            g, sc, sh, len(S), new.func_end(g) - g, len(new.calls(g))))
    for cls, k, slot in ref.slot_of.get(f, ())[:6]:
        nv = new.vt.get(cls)
        tgt = "class missing"
        if nv:
            tgt = ", ".join("%#x(n=%d)" % (v[slot], len(v)) if slot < len(v) else "short(n=%d)" % len(v) for v in nv[:3])
        print("  VT-> %s vt#%d slot %d/%d -> new %s" % (cls[:70], k, slot, len(ref.vt[cls][k]), tgt))
    seen = 0
    for site in ref.callers.get(f, ())[:40]:
        cf = ref.func(site)
        sc = score(ref, new, cf)
        if not sc or sc[0][0] < 0.4:
            continue
        rc = ref.calls(cf); pos = [i for i, (s, _) in enumerate(rc) if s == site][0]
        g = sc[0][2]; nc = new.calls(g)
        guess = "%#x" % nc[pos][1] if len(nc) == len(rc) else "n/a (calls %d vs %d)" % (len(rc), len(nc))
        print("  CALLER ref %#x call#%d/%d -> new caller %#x (score %.2f) => %s" % (cf, pos, len(rc), g, sc[0][0], guess))
        seen += 1
        if seen >= 4:
            break
    if not ref.callers.get(f):
        print("  (no direct callers)")


def main():
    if len(sys.argv) < 4:
        print(__doc__); return 2
    ref, new = Lib(sys.argv[1]), Lib(sys.argv[2])
    for lib, tag in ((ref, "REF"), (new, "NEW")):
        print("%s funcs %d  relocs %d  strings %d  classes %d" % (
            tag, len(lib.starts), len(lib.rel), len(lib.s2f), len(lib.vt)))
    for spec in sys.argv[3:]:
        name, _, addr = spec.partition("=")
        report(ref, new, name, int(addr, 16))
    return 0


if __name__ == "__main__":
    sys.exit(main())
