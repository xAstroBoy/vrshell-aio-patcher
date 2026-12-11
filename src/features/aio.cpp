// ============================================================================
//  Quest-Ctl AIO — NeoZygisk module (one module, ALL libshell.so patches)
// ----------------------------------------------------------------------------
//  Consolidates every previously-separate Quest VR-shell module into ONE clean
//  Zygisk module that patches libshell.so live inside com.oculus.vrshell:
//
//    1. FAR-CLIP REMOVAL  — kill the VR-portal camera's hardcoded 5000 far plane.
//    2. UNLIMITED JUMP    — numAirJumps -> 9999 every locomotion update (ON by
//       default, baked in, applied on shell start) + optional FLY.
//    3. PLAYER CONTROL    — teleport / walk / rotate (via the shell's own
//       ShellApp message queue) + locomotion-output overrides. Driven by props
//       the questctl CLI sets (hsr.tp / hsr.walk / hsr.rot).
//    4. ENV/DEBUG toggles — verbose ShellHsr logs + in-headset ImGui debug-UI.
//
//  The env-control "keep the headset worn + select env" feature is pure root
//  (service.sh + questctl CLI), NOT a libshell patch — see README.
//
//  ──────────────────────────────────────────────────────────────────────────
//  ⚠ EVERY libshell address is located by BYTE-PATTERN SCAN of the loaded
//  libshell.so (embedded in VrShell.apk) — NOT a hardcoded file offset. The user
//  is moving to a NEW shell build; offsets break, pattern scans still find the
//  site. PC-relative targets (ADRP/ADD/LDR-literal that materialize globals) are
//  NOT pattern-matched on their immediate bytes (those re-encode per build) —
//  instead we find the *referencing function* by a unique signature, then DECODE
//  the live ADRP/ADD(or LDR) immediates at a known in-function offset to compute
//  the global's runtime address. Each signature is documented inline.
//
//  ⚠ NeoZygisk lesson: it relocates/hides the module .so after specialize, so any
//  module .data/.bss address baked into an in-shell trampoline goes STALE ->
//  SIGSEGV. Trampolines therefore touch only scratch regs and bake only VALUES,
//  and the player-ctl command block lives in an INDEPENDENT mmap page (never
//  module memory), its 64-bit address baked as an LDR-literal .quad.
//
//  Disk is NEVER modified (mprotect in-memory only); Magisk re-applies each boot.
//  Fail-safe: a missing signature -> that feature no-ops, shell runs stock.
// ============================================================================
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <cstdint>
#include <cinttypes>
#include <exception>
#include <unistd.h>
#include <pthread.h>
#include <dlfcn.h>
#include <elf.h>
#include <sys/mman.h>
#include <sys/system_properties.h>
#include <android/log.h>

#include "zygisk.hpp"

#define LOG_TAG "QuestCtlAIO"
// hookutil.h brings the SHARED feature-status registry (hu::feat_report / get_status_json)
// AND the LOGI/LOGW/LOGE macros bound to LOG_TAG above — so each AIO feature (moonjump,
// far-clip, crashproof, teleport, debug-UI …) registers as a NAMED feature with its control
// bind, visible in logcat "AIO-Status:" and readable by the MCP. Its inline g_feat[] registry
// is the SAME instance the orchestrator + dumper write to (C++17 inline vars merge across TUs).
#include "hookutil.h"
#include "builds.h"            // per-build libshell anchors + fault-proof reads
using hu::feat_report;

// ============================================================================
//  SIGNATURES  (all derived from V205.2 libshell.so; wildcards = PC-rel / imm)
// ============================================================================

// ── FEATURE 1: far-clip — fn__EFA9D0 (per-frame ViewCameraManager update).
//    kFarSig sits at fn+0x1C; the prologue at fn+0 disambiguates the generic sig
//    (93 raw hits) to the one real function. On re-scan, accept the hook stub
//    (0x58000050 = LDR X16,[PC,#8]) as a valid prologue too.
//      prologue : ff 83 01 d1  fd 7b 04 a9  f4 4f 05 a9  fd 03 01 91
//      kFarSig  : 08 cc 40 b9  09 5c 40 f9  08 79 1f 12  08 cc 00 b9   (@fn+0x1C)
//    v210 moved the two fields by 8 (flags 0xCC->0xD4, holder 0xB8->0xC0), so the
//    offset bytes are wildcarded and the holder offset is DECODED from the live
//    `LDR X9,[X0,#holder]` at fn+0x20 instead of being hardcoded. The stack-guard
//    load between prologue and body is part of the signature, which makes it
//    unique on its own (checked on 206 and 210 with scripts/libq.py).
static const uint8_t kFarPrologue[16] = { 0xff,0x83,0x01,0xd1, 0xfd,0x7b,0x04,0xa9, 0xf4,0x4f,0x05,0xa9, 0xfd,0x03,0x01,0x91 };
static const char*   kFarFnSig        = "ff 83 01 d1 fd 7b 04 a9 f4 4f 05 a9 fd 03 01 91 54 d0 3b d5 88 16 40 f9 a8 83 1f f8 "
                                        "08 ?? 40 b9 09 ?? 40 f9 08 79 1f 12 08 ?? 00 b9";
static const int     kFarBodyOff      = 0x1C;        // body (after the 7-insn prologue) starts here
static const int     kFarHolderInsn   = 0x20;        // LDR X9,[X0,#holder]

// ── FEATURE 2 + 3: locomotion — SlideLocomotionController_update.
//    UNIQUE run at fn+0x34 (the two ??-b4 are CBZ branch immediates, PC-rel):
//      37 c0 40 f9 ?? ?? ?? b4 36 c8 40 f9 f4 03 01 aa ?? ?? ?? b4 9a d6 40 f9 03 3c 00 f9
//      = LDR X23,[X1,#0x180]; CBZ X23,*; LDR X22,[X1,#0x190]; MOV X20,X1;
//        CBZ X22,*; LDR X26,[X20,#0x1A8]; STR X3,[X0,#0x78]
//    Func start = hit - 0x34, confirmed by entry word SUB SP,SP,#0x160.
//    IDA-confirmed fields: config=*(a2+400); numAirJumps=*(config+44) (compared
//    > airJumpCount to gate each mid-air jump); jumpInitialVelocity=*(config+32);
//    locomotion output a3+144=newPos, a3+176=per-frame move delta (v127).
//    Register-agnostic: the LDR/MOV destination registers drift with every build's
//    regalloc, and so does the `this` field in the trailing STR X3,[X0,#..] (0x78 on
//    206, 0x68 on 210), so only the a2 struct-offset loads (X1+0x180/0x190, Xn+0x1A8)
//    are fixed. Unique on 206 (@0xedac64) and 210 (@0xa6ab58). The frame size also
//    drifts (#0xF0 / #0x160 / #0x150), so the function start is found by walking
//    back from the hit to the nearest `SUB SP,SP,#imm` instead of a fixed distance.
static const char*    kLocoSig    = "?? c0 40 f9 ?? ?? ?? b4 ?? c8 40 f9 ?? 03 01 aa ?? ?? ?? b4 ?? d6 40 f9 03 ?? 00 f9";
static const int      kLocoMaxBack = 0x60;         // prologue length never exceeded 0x38 so far

// ── FEATURE 3: ShellApp teleport — nativeTeleportToCoordinates.
//    Brackets the g_ShellApp ADRP/LDR pair (?? ?? ?? 90 = ADRP, ?? ?? 40 f9 = LDR):
//      e8 16 40 f9 a8 83 1d f8 ?? ?? ?? 90 ?? ?? 40 f9 ?? ?? 00 b4 f6 03 00 aa
//      = LDR X8,[X23,#stackguard]; STUR X8,[X29,#-0x28]; ADRP X8,g_ShellApp@PAGE;
//        LDR X24,[X8,#g_ShellApp@PAGEOFF]; CBZ X24,*; MOV X22,X0
//    The match address points at the first LDR; ADRP is at match+8, LDR at match+12.
//    Decode them to resolve g_ShellApp's runtime address (no fixed offset).
static const char*    kTpSig     = "e8 16 40 f9 a8 83 1d f8 ?? ?? ?? ?? ?? ?? 40 f9 ?? ?? 00 b4 f6 03 00 aa";
static const int      kTpAdrpOff = 8;              // ADRP is at (match + 8)

// ── FEATURE 3: TypedMessageQueue post — unique prologue (3-way disambiguated):
//      ff 83 01 d1 fd 7b 02 a9 f7 1b 00 f9 f6 57 04 a9 f4 4f 05 a9 fd 83 00 91
//      57 d0 3b d5 f4 03 02 aa e8 16 40 f9 a8 83 1f f8 08 fc df 08 88 09 00 37
static const char*    kTmqSig = "ff 83 01 d1 fd 7b 02 a9 f7 1b 00 f9 f6 57 04 a9 f4 4f 05 a9 fd 83 00 91 57 d0 3b d5 f4 03 02 aa e8 16 40 f9 a8 83 1f f8 08 fc df 08 88 09 00 37";

// ── FEATURE 4: verbose logs — Log_levelEnabled (resolves the logLevel global).
//    Unique prologue; the ADRP that materializes the logLevel byte is at fn+0x30,
//    its LDRB at fn+0x34. Original module wrote 3->5 to unhide DEBUG logs.
//      fd 7b be a9 f3 0b 00 f9 fd 03 00 91 ?? ?? ?? 90 08 01 2d 91
static const char*    kLogSig     = "fd 7b be a9 f3 0b 00 f9 fd 03 00 91 ?? ?? ?? 90 08 01 2d 91";
static const int      kLogAdrpOff = 0x30;          // ADRP@fn+0x30, LDR(B)@fn+0x34

// ── FEATURE 4: debug-UI — ImGuiRenderSystem_register (the ONLY fn referencing the
//    debugui DynamicConfig globals). First ADRL pair materializes the anchor
//    global (debugui.enabled, 0x29C59D0): ADRP@fn+0x14, ADD@fn+0x18. The other 3
//    debugui globals sit at fixed deltas from it within the same data block.
//      fd 7b bd a9 f5 0b 00 f9 f4 4f 02 a9 fd 03 00 91 ca ad 8e 52
//      ?? ?? ?? 90 ?? ?? ?? 91 ?? ?? ?? 90 ?? ?? ?? 91 09 01 80 52
static const char*    kImguiSig     = "fd 7b bd a9 f5 0b 00 f9 f4 4f 02 a9 fd 03 00 91 ca ad 8e 52 ?? ?? ?? 90 ?? ?? ?? 91 ?? ?? ?? 90 ?? ?? ?? 91 09 01 80 52";
static const int      kImguiAdrpOff = 0x14;        // ADRP@fn+0x14, ADD@fn+0x18 -> debugui.enabled global
static const int      kDuEnabledD   = 0x000;       // debugui.enabled       (0x29C59D0)
static const int      kDuConnectD   = 0x0D0;       // debugui.connectOnStart (0x29C5AA0)
static const int      kDuServerD    = 0x130;       // debugui.serverEnabled  (0x29C5B00)
static const int      kDuPortD      = 0x190;       // debugui.localPort      (0x29C5B60)

// ── FEATURE 5: CRASHPROOF — AssetManager_initLoadedAsset (per-asset init dispatch,
//    runs on HSR:Async). Wrap it in a C++ try/catch so a Meta initializer that
//    THROWS std::length_error (unguarded std::string resize — the lakeside skinned
//    tree) is caught at the function boundary, logged, and turned into the SAME
//    graceful "asset failed" return (low byte 0xDB = (uint8_t)-25) that the
//    No-AssetInitializer path returns. Env then loads MINUS the bad mesh instead of
//    crash-looping (terminate). The throw is EARLY — before the SharedMutex lock and
//    dependency-map writes — so catching at the boundary holds no lock / mutates no
//    map = safe. fn__D8522C (the caller) only LOGS a non-zero return and continues.
//    Entry sig (48 bytes, ALL fixed — no PC-relative imm in the prologue, so no
//    wildcards): the full register-save prologue + 0x1D0 frame + TPIDR_EL0 stack
//    guard read + `ldr x8,[x1]` disambiguates from 4 sibling fns sharing the prologue.
//      fd 7b ba a9 fc 6f 01 a9 fd 03 00 91 fa 67 02 a9
//      f8 5f 03 a9 f6 57 04 a9 f4 4f 05 a9 ff 43 07 d1
//      5c d0 3b d5 88 17 40 f9 a8 83 1e f8 28 00 40 f9
//    v210: the frame grew (0x1D0 -> 0x210) and the stack-guard base moved X28 -> X23,
//    so those bytes are wildcarded; the sibling functions that share the prologue are
//    told apart by what follows instead: STR X6,[SP,#0xD0]; CBNZ X8; MOV W19,WZR;
//    MOV Wn,#0xFD. Unique on 206 (@0xc1b050) and 210 (@0x9268a4).
static const char* kInitAssetSig =
    "fd 7b ba a9 fc 6f 01 a9 fd 03 00 91 fa 67 02 a9 f8 5f 03 a9 f6 57 04 a9 f4 4f 05 a9 ff ?? ?? d1 "
    "?? d0 3b d5 ?? ?? 40 f9 a8 83 1e f8 28 00 40 f9 e6 6b 00 f9 ?? ?? 00 b5 f3 03 1f 2a ?? 1f 80 52";

// ============================================================================
//  Player-control command block — lives in an mmap'd page (NOT module .data).
//  Layout baked into the loco trampoline's byte offsets; do not reorder.
// ============================================================================
struct CmdBlock {
    volatile uint32_t tp_pending;   // +0  : 1 = apply teleport delta this frame (auto-clears)
    volatile float    tp[3];        // +4  : target x,y,z
    volatile uint32_t walk_on;      // +16 : 1 = force the per-frame move delta
    volatile float    walk[2];      // +20 : fwd, strafe
    volatile uint32_t tick;         // +28 : trampoline increments each loco-update call
    volatile float    curpos[3];    // +32 : trampoline copies a3+144 here each frame (live player pos)
    volatile uint64_t a3_addr;      // +48 : trampoline stores a3 here (probe jump-button bytes from the worker)
    volatile uint32_t moon_on;      // +56 : 1 = moonjump active
    volatile uint32_t moon_off;     // +60 : (reserved)
    volatile float    moon_rise;    // +64 : per-frame vertical lift while latched
    volatile uint32_t moon_timer;   // +68 : countdown; trampoline lifts while >0, refreshed each jump pulse
    volatile uint32_t moon_hold;    // +72 : frames to keep lifting after each jump pulse (bridges the gaps)
    volatile uint64_t cfg_addr;     // +80 : trampoline stores config=*(a2+400) here (probe numAirJumps/jumpInitVel)
    volatile uint64_t cc_addr;      // +88 : trampoline stores char-controller v10=*(*(a2+384)+240) (probe vy field)
    volatile uint64_t a2_addr;      // +96 : trampoline stores a2 (loco input/context) — probe jump mode-gate flags
    volatile uint64_t pc_addr;      // +104: ccmove probe stores a1 (PhysxCharacterController) — find jump-velocity slot
    volatile float    pc_y32;       // +112: a1+32.y snapshot at move() entry
    volatile float    pc_y64;       // +116: a1+64.y snapshot
    volatile float    pc_y96;       // +120: a1+96.y (velocity) snapshot
    volatile uint32_t jbtn;         // +124: a2 button-candidate bytes [144,160,192,208] (synchronous probe)
    volatile uint64_t hpi_addr;     // +128: HsrPlayerInput component (captured in vf4 hook) — raw button states
    volatile uint32_t jbtn_off;     // +136: HsrPlayerInput offset of the JUMP button's pressed byte (once found)
    volatile uint32_t nogravity;    // +140: 1 = zero the vertical velocity every frame (no fall after teleport) —
                                    //       the editor "Player" gizmo / MCP `nogravity` toggle. Baked into ccmove @+140.
    volatile uint32_t cfg_ok;       // +144: 1 = the locomotion config layout was validated; the loco trampoline only
                                    //       writes numAirJumps / jumpInitialVelocity while this is set.
    volatile float    slope_deg;    // +148: walkable slope limit override in degrees (0 = use the game's own)
    volatile uint32_t naj_p1;       // +152: numAirJumps to store each frame, PLUS ONE (0 = leave the config alone)
    volatile uint32_t jumpvel_bits; // +156: jumpInitialVelocity to store each frame, float bits (0 = leave alone)
};

// ============================================================================
//  Property helpers — hsr.<name> or persist.hsr.<name>
// ============================================================================
static bool prop_on(const char* name, bool dflt) {
    char buf[PROP_VALUE_MAX] = {0}, k[96];
    snprintf(k, sizeof k, "hsr.%s", name);
    if (__system_property_get(k, buf) <= 0) { snprintf(k, sizeof k, "persist.hsr.%s", name); __system_property_get(k, buf); }
    if (!buf[0]) return dflt;
    char c = buf[0]; return c=='1'||c=='t'||c=='T'||c=='y'||c=='Y';
}
static float prop_f(const char* name, float dflt, float lo, float hi) {
    char buf[PROP_VALUE_MAX] = {0}, k[96];
    snprintf(k, sizeof k, "hsr.%s", name);
    if (__system_property_get(k, buf) <= 0) { snprintf(k, sizeof k, "persist.hsr.%s", name); __system_property_get(k, buf); }
    if (!buf[0]) return dflt;
    float v = strtof(buf, nullptr);
    return (v > lo && v < hi) ? v : dflt;
}

static void wr32(uint8_t* p, uint32_t v) {
    size_t PG=(size_t)sysconf(_SC_PAGESIZE); uintptr_t pg=(uintptr_t)p & ~(uintptr_t)(PG-1);
    if (mprotect((void*)pg, PG, PROT_READ|PROT_WRITE)==0) *(volatile uint32_t*)p = v;
}
static void wr8(uint8_t* p, uint8_t v) {
    size_t PG=(size_t)sysconf(_SC_PAGESIZE); uintptr_t pg=(uintptr_t)p & ~(uintptr_t)(PG-1);
    if (mprotect((void*)pg, PG, PROT_READ|PROT_WRITE)==0) *(volatile uint8_t*)p = v;
}

// ============================================================================
//  ARM64 instruction decode — resolve a PC-relative global from live bytes.
// ============================================================================
static uint64_t adrp_page(uint8_t* pc) {            // ADRP at *pc -> the page base it computes
    uint32_t w = *(uint32_t*)pc;
    int64_t immlo = (w >> 29) & 3, immhi = (w >> 5) & 0x7FFFF;
    int64_t imm = (immhi << 2) | immlo;
    if (imm & (1LL<<20)) imm -= (1LL<<21);          // sign-extend 21 bits
    return ((uint64_t)pc & ~0xFFFULL) + ((uint64_t)imm << 12);
}
static uint32_t add_imm(uint32_t w)  { return (w >> 10) & 0xFFF; }                 // ADD (imm)  unscaled
static uint32_t ldr_uoff(uint32_t w) {                                            // LDR/LDRB (uimm) -> scaled byte offset
    uint32_t imm12 = (w >> 10) & 0xFFF;
    uint32_t sz = (w >> 30) & 3;                    // size field -> element scale (LDRB sz=0)
    return imm12 << sz;
}
// Resolve the global addressed by an ADRP at adrp_pc followed by ADD/LDR at adrp_pc+4.
static uint8_t* resolve_adrp_global(uint8_t* adrp_pc) {
    uint64_t page = adrp_page(adrp_pc);
    uint32_t nextw = *(uint32_t*)(adrp_pc + 4);
    uint32_t off;
    if ((nextw & 0x7F800000u) == 0x11000000u || (nextw & 0x7F800000u) == 0x91000000u)
        off = add_imm(nextw);                       // ADD Xd, Xn, #imm (32/64-bit)
    else
        off = ldr_uoff(nextw);                      // LDR/LDRB Xt, [Xn, #imm]
    return (uint8_t*)(page + off);
}

// ============================================================================
//  Pattern scanner over the embedded libshell's exec segments
// ============================================================================
typedef uint8_t* (*scan_cb)(uint8_t* lo, uint8_t* hi);
static uint8_t* for_each_exec_seg(scan_cb cb) {
    FILE* f = fopen("/proc/self/maps", "re");
    if (!f) return nullptr;
    char line[1024]; uint8_t* hit = nullptr;
    while (fgets(line, sizeof line, f) && !hit) {
        if (!strstr(line, "VrShell.apk") && !strstr(line, "libshell")) continue;
        uintptr_t lo = 0, hi = 0; char perms[8] = {0};
        if (sscanf(line, "%" SCNxPTR "-%" SCNxPTR " %7s", &lo, &hi, perms) != 3 || hi <= lo || perms[2] != 'x') continue;
        mprotect((void*)lo, (size_t)(hi - lo), PROT_READ | PROT_EXEC);
        hit = cb((uint8_t*)lo, (uint8_t*)hi);
    }
    fclose(f);
    return hit;
}

// FEATURE 5 backtrace: the WHOLE libshell mapped range (any perm), for the
// frame-chain "is this return address inside libshell?" test. Captured lazily.
static uintptr_t g_libLo = 0, g_libHi = 0;
static void capture_lib_range() {
    FILE* f = fopen("/proc/self/maps", "re");
    if (!f) return;
    char line[1024]; uintptr_t lo = (uintptr_t)-1, hi = 0;
    while (fgets(line, sizeof line, f)) {
        if (!strstr(line, "VrShell.apk") && !strstr(line, "libshell")) continue;
        uintptr_t a = 0, b = 0;
        if (sscanf(line, "%" SCNxPTR "-%" SCNxPTR, &a, &b) != 2 || b <= a) continue;
        if (a < lo) lo = a;
        if (b > hi) hi = b;
    }
    fclose(f);
    if (hi > lo) { g_libLo = lo; g_libHi = hi; }
}

// Parse a "AA BB ?? CC" pattern string into bytes[]/mask[] (mask 0 = wildcard).
static int parse_sig(const char* s, uint8_t* bytes, uint8_t* mask, int cap) {
    int n = 0;
    auto hex = [](char c)->int{ return (c>='0'&&c<='9')?c-'0':((c|0x20)>='a'&&(c|0x20)<='f')?(c|0x20)-'a'+10:-1; };
    for (const char* p = s; *p && n < cap; ) {
        while (*p == ' ') ++p;
        if (!*p) break;
        if (p[0] == '?') { bytes[n]=0; mask[n]=0; ++n; p += (p[1]=='?')?2:1; }
        else { int h=hex(p[0]), l=hex(p[1]); if (h<0||l<0) break; bytes[n]=(uint8_t)((h<<4)|l); mask[n]=0xFF; ++n; p+=2; }
    }
    return n;
}
// Generic masked scan of a single [lo,hi) range.
static uint8_t* scan_seg(uint8_t* lo, uint8_t* hi, const uint8_t* b, const uint8_t* m, int n) {
    if (n <= 0) return nullptr;
    uint8_t* end = hi - n;
    for (uint8_t* p = lo; p <= end; ++p) {
        int i = 0; for (; i < n; ++i) if (m[i] && p[i] != b[i]) break;
        if (i == n) return p;
    }
    return nullptr;
}

// ---- FEATURE 1 locator: the whole function head (prologue + stack guard + body) ----
// Once the far-clip hook is installed the first 16 bytes are our jump stub, so a re-scan
// (the dumper looks for the same anchor) matches on the part after the prologue instead.
static uint8_t* cb_find_far(uint8_t* lo, uint8_t* hi) {
    static uint8_t b[64], m[64]; static int n = 0; if (!n) n = parse_sig(kFarFnSig, b, m, sizeof b);
    uint8_t* p = scan_seg(lo, hi, b, m, n);
    if (p) return p;
    for (p = scan_seg(lo + 16, hi, b + 16, m + 16, n - 16); p; p = scan_seg(p + 1, hi, b + 16, m + 16, n - 16)) {
        uint8_t* fn = p - 16;
        if (fn >= lo && *(uint32_t*)fn == 0x58000050u) return fn;
    }
    return nullptr;
}
static uint8_t* find_far() { return for_each_exec_seg(cb_find_far); }
// The dumper TU anchors on the same function (it identifies the build + load bias from it).
extern "C" uint8_t* aio_find_far_anchor() { return find_far(); }

// ---- FEATURE 5 locator: kInitAssetSig (masked prologue + first body insns, unique) ----
static uint8_t* cb_find_init_asset(uint8_t* lo, uint8_t* hi) {
    static uint8_t b[96], m[96]; static int n = 0; if (!n) n = parse_sig(kInitAssetSig, b, m, sizeof b);
    uint8_t* p = scan_seg(lo, hi, b, m, n);
    if (p) return p;
    // already wrapped: the first 16 bytes are our jump stub, match on the rest
    for (p = scan_seg(lo + 16, hi, b + 16, m + 16, n - 16); p; p = scan_seg(p + 1, hi, b + 16, m + 16, n - 16)) {
        uint8_t* fn = p - 16;
        if (fn >= lo && *(uint32_t*)fn == 0x58000050u) return fn;
    }
    return nullptr;
}
static uint8_t* find_init_asset() { return for_each_exec_seg(cb_find_init_asset); }

// ---- FEATURE 2/3 locator: loco sig -> walk back to the function's SUB SP,SP,#imm ----
// Before the hook the entry word is `SUB SP,SP,#frame`; after it, our jump stub. The word
// in front of a function start is the previous function's tail (RET / B / BL / UDF pad).
static uint8_t* cb_find_loco(uint8_t* lo, uint8_t* hi) {
    static uint8_t b[64], m[64]; static int n = 0; if (!n) n = parse_sig(kLocoSig, b, m, sizeof b);
    for (uint8_t* p = scan_seg(lo, hi, b, m, n); p; p = scan_seg(p + 1, hi, b, m, n)) {
        if (((uintptr_t)p & 3) != 0) continue;
        for (int back = 0x20; back <= kLocoMaxBack; back += 4) {
            uint8_t* fn = p - back;
            if (fn < lo + 4) break;
            uint32_t w = *(uint32_t*)fn, prev = *(uint32_t*)(fn - 4);
            bool entry = (w & 0xFFC003FFu) == 0xD10003FFu || w == 0x58000050u;
            bool tail  = prev == 0xD65F03C0u || (prev & 0x7C000000u) == 0x14000000u || prev == 0 || prev == 0xD503201Fu;
            if (entry && tail) return fn;
        }
    }
    return nullptr;
}
static uint8_t* find_loco() { return for_each_exec_seg(cb_find_loco); }

// ---- generic "find by sig string" (for tp / tmq / log / imgui anchors) ----
static const uint8_t* g_b; static const uint8_t* g_m; static int g_n;
static uint8_t* cb_find_generic(uint8_t* lo, uint8_t* hi) { return scan_seg(lo, hi, g_b, g_m, g_n); }
static uint8_t* find_sig(const char* sig) {
    static uint8_t b[128], m[128]; int n = parse_sig(sig, b, m, sizeof b);
    g_b = b; g_m = m; g_n = n; return for_each_exec_seg(cb_find_generic);
}

// ============================================================================
//  Trampoline install (overwrites fn[0..15] with an absolute jump to mmap'd code)
// ============================================================================
static bool install_hook(uint8_t* fn, const uint32_t* code, int words) {
    size_t PG = (size_t)sysconf(_SC_PAGESIZE);
    void* tramp = mmap(nullptr, PG, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (tramp == MAP_FAILED) return false;
    memcpy(tramp, code, (size_t)words*4);
    mprotect(tramp, PG, PROT_READ|PROT_EXEC);
    __builtin___clear_cache((char*)tramp, (char*)tramp + (size_t)words*4);
    uintptr_t tr = (uintptr_t)tramp;
    uint32_t jmp[4] = { 0x58000050u, 0xD61F0200u, (uint32_t)(tr & 0xFFFFFFFFu), (uint32_t)((uint64_t)tr >> 32) };
    uintptr_t a = (uintptr_t)fn & ~(uintptr_t)(PG-1);
    uintptr_t b = ((uintptr_t)fn + 16 + PG - 1) & ~(uintptr_t)(PG-1);
    if (mprotect((void*)a, b-a, PROT_READ|PROT_WRITE|PROT_EXEC) != 0) return false;
    memcpy(fn, jmp, 16);
    mprotect((void*)a, b-a, PROT_READ|PROT_EXEC);
    __builtin___clear_cache((char*)fn, (char*)fn + 16);
    return true;
}

// arm64 encoders for the player-ctl detour
static inline uint32_t LDR_W (int rt,int rn,int off){ return 0xB9400000u | ((uint32_t)(off>>2)<<10) | ((uint32_t)rn<<5) | (uint32_t)rt; }
static inline uint32_t STR_W (int rt,int rn,int off){ return 0xB9000000u | ((uint32_t)(off>>2)<<10) | ((uint32_t)rn<<5) | (uint32_t)rt; }
static inline uint32_t CBZ_W (int rt,int n_ins){     return 0x34000000u | (((uint32_t)n_ins & 0x7FFFF)<<5) | (uint32_t)rt; }
static inline uint32_t LDR_XLIT(int rt,int n_words){ return 0x58000000u | (((uint32_t)n_words & 0x7FFFF)<<5) | (uint32_t)rt; }

// ============================================================================
//  FEATURE 1 — far-clip hook on fn__EFA9D0
// ============================================================================
//  The per-eye far planes live at cam+164 / cam+188 where
//      cam = *( *( *(a1 + holder) ) + 120 )            (holder: 0xB8 on 206, 0xC0 on 210)
//  The chain used to be walked by a hand-assembled trampoline that stored blindly. It is a
//  C callback now, and the FIRST frames are a validation phase: every hop is read through
//  process_vm_readv (a wrong layout returns an error instead of crashing the shell) and
//  the two current values must look like far planes before anything is written. Only then
//  does it switch to the plain per-frame store. If a build moves the chain, far-clip
//  reports FAILED with the values it saw and the shell is left untouched.
static int               g_far_holder = 0;      // decoded from LDR X9,[X0,#holder]
static uint32_t          g_far_bits   = 0;      // requested far plane (float bits)
static volatile int      g_far_state  = 0;      // 0 validating, 1 armed, -1 rejected
static volatile uint32_t g_far_bad    = 0;
static bool far_plausible(uint32_t bits) { float f; memcpy(&f, &bits, 4); return f >= 50.0f && f <= 1.0e9f; }
extern "C" __attribute__((used))
void aio_far_cb(uint64_t a1, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t) {
    int st = g_far_state;
    if (st < 0 || !a1) return;
    if (st == 0) {
        uint64_t holder = 0, mgr = 0, cam = 0; uint32_t l = 0, r = 0;
        if (!lsb::safe_rd(a1 + (uint64_t)g_far_holder, &holder, 8) || !holder) return;   // not built yet
        if (!lsb::safe_rd(holder, &mgr, 8) || !mgr) return;
        if (!lsb::safe_rd(mgr + 120, &cam, 8) || !cam) return;
        if (!lsb::safe_rd(cam + 164, &l, 4) || !lsb::safe_rd(cam + 188, &r, 4)) return;
        if (!far_plausible(l) || !far_plausible(r)) {
            if (++g_far_bad == 600) {
                float fl, fr; memcpy(&fl, &l, 4); memcpy(&fr, &r, 4);
                char d[96]; snprintf(d, sizeof d, "cam+164/188 = %g / %g: not far planes (layout moved)", fl, fr);
                g_far_state = -1; feat_report("far-clip", false, d);
            }
            return;
        }
        float fl, fr, want; memcpy(&fl, &l, 4); memcpy(&fr, &r, 4); memcpy(&want, &g_far_bits, 4);
        char d[96]; snprintf(d, sizeof d, "cam far %.0f/%.0f -> %.0f", fl, fr, want);
        LOGI("FAR-CLIP validated: holder=+0x%x %s", g_far_holder, d);
        g_far_state = 1; feat_report("far-clip", true, d);
        *(volatile uint32_t*)(cam + 164) = g_far_bits; *(volatile uint32_t*)(cam + 188) = g_far_bits;
        return;
    }
    uint64_t holder = *(volatile uint64_t*)(a1 + (uint64_t)g_far_holder); if (!holder) return;
    uint64_t mgr = *(volatile uint64_t*)holder;                            if (!mgr) return;
    uint64_t cam = *(volatile uint64_t*)(mgr + 120);                       if (!cam) return;
    *(volatile uint32_t*)(cam + 164) = g_far_bits;                         // left eye far
    *(volatile uint32_t*)(cam + 188) = g_far_bits;                         // right eye far
}

static void apply_farclip(uint8_t* fn, float farVal) {
    if (*(volatile uint32_t*)fn == 0x58000050u) { LOGW("far-clip already hooked — skipping"); return; }
    uint32_t ld = *(volatile uint32_t*)(fn + kFarHolderInsn);
    if ((ld & 0xFFC003FFu) != 0xF9400009u || memcmp(fn, kFarPrologue, sizeof kFarPrologue) != 0) {
        LOGW("far-clip: unexpected head (insn@+0x20=%08x) — left stock", ld);
        feat_report("far-clip", false, "holder load / prologue mismatch"); return;
    }
    g_far_holder = (int)(((ld >> 10) & 0xFFFu) << 3);              // LDR X9,[X0,#imm12*8]
    memcpy(&g_far_bits, &farVal, 4);
    if (hu::install_entry_hook(fn, (void*)aio_far_cb)) {
        LOGI("FAR-CLIP hooked: fn@0x%" PRIxPTR " holder=+0x%x far=%.0f (validating layout)", (uintptr_t)fn, g_far_holder, farVal);
        feat_report("far-clip", false, "hooked, waiting for a rendered frame to validate");
    } else { LOGW("far-clip: install failed (left stock)"); feat_report("far-clip", false, "install_entry_hook failed"); }
}

// ============================================================================
//  NO-MENU — suppress the Navigator (app-library) that AUTO-OPENS on shell restart.
//  The center panel over the env = Meta's "Navigator". IDA: every show path (the two
//  home-button FlowControllers AND the ShellApp startup/resume handler ShellApp__A8DF34)
//  funnels through NavigatorController__10D2C24 @ libshell+0x10D2C24. We no-op it
//  (MOV X0,#0 ; RET) so it never shows -> the shell lands straight in the env, no menu.
//  Prologue-VERIFIED vs the IDB (device build == IDB, prologue-confirmed) so a stale
//  offset can NEVER patch wrong code. base = far-clip anchor fn - 0xEFA9D0. Toggle: hsr.nonav.
//  The address + expected prologue come from the per-build table (common/builds.h); the build
//  is identified from the far-clip anchor, so an unknown build skips instead of guessing.
static void apply_nonav(uint8_t* far_fn) {
    uint8_t* base = nullptr;
    const lsb::Build* bld = lsb::identify(far_fn, &base);
    if (!bld) { LOGW("no-menu: libshell build not in the table -> SKIP"); feat_report("no-menu", false, "unknown libshell build"); return; }
    LOGI("libshell build %s, base @ %p", bld->name, (void*)base);
    uint8_t* fn = lsb::site(base, bld->nav);
    if (!fn) {
        LOGW("no-menu: NavigatorController site missing / prologue MISMATCH on build %s -> SKIP", bld->name);
        feat_report("no-menu", false, "NavigatorController prologue mismatch"); return; }
    uint32_t code[2] = {0xD2800000u, 0xD65F03C0u};                   // MOV X0,#0 ; RET
    size_t PG=(size_t)sysconf(_SC_PAGESIZE); uintptr_t a=(uintptr_t)fn & ~(uintptr_t)(PG-1);
    if (mprotect((void*)a, PG, PROT_READ|PROT_WRITE|PROT_EXEC)==0) {
        memcpy(fn, code, 8); mprotect((void*)a, PG, PROT_READ|PROT_EXEC);
        __builtin___clear_cache((char*)fn,(char*)fn+8);
        LOGI("NO-MENU: NavigatorController@%p no-oped — menu won't auto-open on restart", (void*)fn);
        feat_report("no-menu", true, "Navigator auto-open suppressed");
    } else { LOGW("no-menu: mprotect failed"); feat_report("no-menu", false, "mprotect failed"); }
}

// ============================================================================
//  MOONJUMP — mid-function hook in PhysxCharacterController::move at 0xA96718, RIGHT AFTER the gravity
//  recompute (0xa9670c) and BEFORE the displacement v125 = a1+32 + a1+64 + *(v3+80) is computed (0xa968ac).
//  v3 (the gravity/jump accumulator component) is live in X20 here; its vertical = v3+84. The game's own
//  jump writes +0.06 to v3+84 (probe-confirmed: +0.06 jump, -0.067 fall). While the jump button (a3+97) is
//  held, we ADD cmd.moon_rise to v3+84 here -> v125.y rises -> the capsule sweeps up via the game's OWN
//  move path = fly. Release -> we stop -> the game's gravity (untouched) resumes. The 4 instructions at
//  0xA96718 are plain reg-relative (LDR Q1,[X19,#96]; STRH WZR,[X8]; LDR X8,[X19,#408]; STR WZR,[X19,#576]),
//  position-independent, so relocating them is safe. We only touch X9/X10/X11/S1/S2 (scratch) + read X20.
// ============================================================================
// SELF-LOCATING move() site (replaces the stale loco-relative fixed offset loco-0x18CCEA0+0xA96718,
// which on 205.0.0.286.540 lands on a `BR X8` from an unrelated fn => install_hook would corrupt it =>
// ShellMain SIGABRT/soft-brick). The 16-byte signature IS the exact 4 instructions we relocate
// (LDR Q1,[X19,#96]; STRH WZR,[X8]; LDR X8,[X19,#408]; STR WZR,[X19,#576]), so a byte-exact hit is
// SIMULTANEOUSLY the locate AND the verify — any build drift that moves/changes the site => no hit =>
// moonjump skips, never patches wrong code. (Confirmed unique in this libshell @ file 0xa96730.)
static const uint8_t kMoveSig[16] = { 0x61,0x1a,0xc0,0x3d, 0x1f,0x01,0x00,0x79,
                                      0x68,0xce,0x40,0xf9, 0x7f,0x42,0x02,0xb9 };
static uint8_t* cb_find_move(uint8_t* lo, uint8_t* hi) {
    uint8_t* end = hi - sizeof kMoveSig;
    for (uint8_t* p = lo; p <= end; ++p) if (memcmp(p, kMoveSig, sizeof kMoveSig) == 0) return p;
    return nullptr;
}
static uint8_t* find_move() { return for_each_exec_seg(cb_find_move); }

static void apply_ccmove(uint8_t* loco, CmdBlock* cmd) {
    (void)loco;                                    // self-locates now (loco-relative offset went stale)
    uint8_t* fn = find_move();                     // byte-exact scan = locate + verify in one
    if (!fn) { LOGW("ccmove: move() post-gravity sig not found (build drift) — left stock");
        feat_report("moonjump", false, "move() sig not found (build drift)"); return; }
    uintptr_t cont = (uintptr_t)fn + 16;           // resume after the 4 relocated insns
    uint32_t c[32]; int n = 0;
    int ldrcmd=n++;                      // LDR X10,[PC,#cmdq]
    int bv3=n++;                         // CBZ X20, run        (v3 null -> skip)
    c[n++]=0xBD405681u;                  // LDR S1,[X20,#84]    v3+84 (accumulator.y)
    c[n++]=0xBD007141u;                  // STR S1,[X10,#112]   snapshot -> cmd.pc_y32
    c[n++]=LDR_W(9,10,56);               // W9 = cmd.moon_on
    int bon=n++;                         // CBZ W9, run
    c[n++]=0xF940414Bu;                  // LDR X11,[X10,#128]  hpi_addr (HsrPlayerInput)
    int ba3=n++;                         // CBZ X11, run
    c[n++]=0x39430969u;                  // LDRB W9,[X11,#194]  hpi+0xC2 = RAW jump button pressed (1 held, 0 released)
    int bheld=n++;                       // CBZ W9, run
    c[n++]=0xBD404142u;                  // LDR S2,[X10,#64]    cmd.moon_rise
    c[n++]=0x1E222821u;                  // FADD S1,S1,S2
    c[n++]=0xBD005681u;                  // STR S1,[X20,#84]    v3+84 += moon_rise  (the jump's OWN accumulator)
    // NO-GRAVITY: zero the vertical velocity accumulator (v3+84) every frame so the player never falls after a
    // teleport (holds height for close-up inspection). Overrides gravity AND the moon add — reached by every
    // branch that passed the X20-null check (bon/ba3/bheld land at `ng`), so X20 is always valid here.
    int ng=n;
    c[n++]=LDR_W(9,10,140);              // W9 = cmd.nogravity  (+140)
    int bng=n++;                         // CBZ W9, run
    c[n++]=STR_W(31,20,84);              // STR WZR,[X20,#84]   v3+84 = 0.0  (no vertical velocity = no fall)
    int run=n;
    c[n++]=0x3DC01A61u; c[n++]=0x7900011Fu; c[n++]=0xF940CE68u; c[n++]=0xB902427Fu; // relocated 4 (reg-relative)
    c[n++]=0x58000049u;                  // LDR X9,[PC,#8]
    c[n++]=0xD61F0120u;                  // BR X9 -> 0xA96728
    c[n++]=(uint32_t)(cont & 0xFFFFFFFFu); c[n++]=(uint32_t)((uint64_t)cont>>32);   // .quad cont
    int cmdq=n; c[n++]=(uint32_t)((uintptr_t)cmd & 0xFFFFFFFFu); c[n++]=(uint32_t)((uint64_t)(uintptr_t)cmd>>32); // .quad cmd
    c[ldrcmd]=LDR_XLIT(10, cmdq-ldrcmd);
    c[bv3]  =0xB4000000u | (((uint32_t)(run-bv3)&0x7FFFFu)<<5) | 20u;     // CBZ X20, run  (v3 null -> skip all writes)
    c[bon]  =CBZ_W(9, ng-bon);                                           // moon_on off  -> still apply nogravity
    c[ba3]  =0xB4000000u | (((uint32_t)(ng-ba3)&0x7FFFFu)<<5) | 11u;      // CBZ X11, ng   (no hpi -> nogravity still)
    c[bheld]=CBZ_W(9, ng-bheld);                                         // jump not held -> still apply nogravity
    c[bng]  =CBZ_W(9, run-bng);                                          // nogravity off -> run
    if (install_hook(fn, c, n)) { LOGI("MOONJUMP-CC: move@0x%" PRIxPTR " hooked (v3+84 post-gravity)", (uintptr_t)fn);
        feat_report("moonjump", true, "BIND: hold JUMP btn = fly (hsr.moonjump)"); }
    else                        { LOGW("ccmove: install failed (left stock)");
        feat_report("moonjump", false, "ccmove move() sig not hooked"); }
}

// ============================================================================
//  STAND ON ANYTHING — widen the game's own "is this ground walkable" test.
//
//  The player is a PhysX capsule controller (PxCapsuleControllerDesc, nonWalkableMode =
//  ePREVENT_CLIMBING, so PhysX itself never forces a slide). The sliding comes from
//  PhysxCharacterController::move: after the sweep it takes the ground normal (this+0x230),
//  dots it with up and compares against cos(slopeLimitDegrees) from the character-controller
//  component:        supported (this+0x213) = dot(normal, up) >= cos(limit) + eps
//  Only when `supported` is set does it clear the fall/slide accumulators and hand control
//  back; otherwise you keep sliding with no say over direction, and a jump from there starts
//  from that state. Environment collision that is even slightly tilted, faceted or built from
//  coarse triangles fails the stock limit, which is the "can't stand on it" behaviour.
//
//  Hook: the 4 instructions that finish the dot product, right before `FMUL S0,Sdeg,Srad`.
//  The trampoline re-runs them and then replaces Sdeg (the limit in degrees, just loaded from
//  the component) with cmd.slope_deg when that is non-zero. Live-tunable: `setprop
//  hsr.slopelimit <degrees>` (default 89 = any surface that faces up at all; 0 = stock).
//  PhysX's own climb limit is untouched, so this changes where you can STAND, not what you
//  can walk up.
// ============================================================================
static const char* kSlopeSig = "?? ?? 40 bd ?? ?? ?? 3d ?? ?? ?? ?? ?? ?? ?? bd 00 dc 21 6e 01 d4 20 2e 00 04 14 5e ?? 28 20 1e ?? 08 ?? 1e";
static const int   kSlopeSiteOff = 0x10;
static void apply_slope(CmdBlock* cmd) {
    uint8_t* hit = find_sig(kSlopeSig);
    if (!hit) { LOGW("slope: walkable-test site not found on this build — left stock");
                feat_report("stand-anywhere", false, "slope test site not found on this build"); return; }
    uint8_t* site = hit + kSlopeSiteOff;
    const uint32_t* s = (const uint32_t*)site;
    uint32_t mul = s[4];                                               // FMUL S0,Sdeg,Srad
    if ((mul & 0xFFE0FC1Fu) != 0x1E200800u || hu::is_pcrel(s[0]) || hu::is_pcrel(s[1]) || hu::is_pcrel(s[2]) || hu::is_pcrel(s[3])) {
        feat_report("stand-anywhere", false, "slope test site has an unexpected shape"); return; }
    uint32_t deg = (mul >> 5) & 31u;                                   // register holding the limit in degrees
    uintptr_t cont = (uintptr_t)site + 16;
    uint32_t c[16]; int n = 0;
    memcpy(&c[n], site, 16); n += 4;                                   // the 4 originals (dot product)
    int ldrcmd = n++;                                                  // LDR X16,[PC,#cmdq]
    c[n++] = LDR_W(17, 16, 148);                                       // W17 = cmd.slope_deg (float bits)
    c[n++] = CBZ_W(17, 2);                                             // 0 -> keep the component's own limit
    c[n++] = 0x1E270000u | (17u << 5) | deg;                           // FMOV Sdeg,W17
    c[n++] = 0x58000050u;                                              // LDR X16,[PC,#8]
    c[n++] = 0xD61F0200u;                                              // BR  X16 -> site+16
    c[n++] = (uint32_t)(cont & 0xFFFFFFFFu); c[n++] = (uint32_t)((uint64_t)cont >> 32);
    int cmdq = n; c[n++] = (uint32_t)((uintptr_t)cmd & 0xFFFFFFFFu); c[n++] = (uint32_t)((uint64_t)(uintptr_t)cmd >> 32);
    c[ldrcmd] = LDR_XLIT(16, cmdq - ldrcmd);
    if (install_hook(site, c, n)) {
        LOGI("SLOPE: walkable test @0x%" PRIxPTR " hooked (limit reg S%u, override %.1f deg)", (uintptr_t)site, deg, (double)cmd->slope_deg);
        char d[96]; snprintf(d, sizeof d, "walkable slope limit %.0f deg (hsr.slopelimit; 0 = stock)", (double)cmd->slope_deg);
        feat_report("stand-anywhere", true, d);
    } else feat_report("stand-anywhere", false, "install failed");
}

// ============================================================================
//  INPUT capture — hook HsrPlayerInput_vf4 at loc_13F01B0 (X0 = the HsrPlayerInput component, which holds the
//  raw per-frame ButtonState array). Store it to cmd.hpi_addr so the worker can read the un-latched jump button
//  ("pressed" bytes at +0x50/+0xA0/+0xC2/+0xF2/+0x122/+0x152/+0x182/+0x1B2/+0x1E2) for a clean hold-to-fly gate.
//  The 4 reloc'd insns are reg-relative; we continue via X16 so the original's X9 (=*(X1+8)) survives to 0x13F01C0.
// ============================================================================
// SELF-LOCATING HsrPlayerInput_vf4 site — the 4 relocated originals ARE the signature (locate+verify
// in one). It happens to still sit at the loco-relative offset on 205.0.0.286.540 (moved +0x60 with
// loco, unlike move() which moved +0x18), but self-locating survives independent drift and never
// blind-patches on a miss. Confirmed unique @ file 0x13f0210.
//
// v210: the four instructions kept their shape but changed registers (W8/X9/W10 became
// W9/X10/X8), so a byte-exact 16-byte signature of the site no longer hits. The function HEAD
// is identical across builds, so that is the signature now and the site is its +0x30 (the
// target of the head's `B.NE`), checked instruction by instruction before anything is written:
//      LDRH Wa,[X1,#0x10] ; LDR Xb,[X1,#8] ; <anything not PC-relative> ; STRH Wa,[X0,#0x20]
// The four originals are copied verbatim into the trampoline, which uses X16 only (the
// intra-procedure scratch register, never live inside a function body), so whatever
// registers the build picked stay intact.
static const char* kHpiFnSig = "28 84 41 39 1f 05 00 71 41 01 00 54 28 c0 40 79 29 2c 40 f9 08 40 1e 79";
static const int   kHpiSiteOff = 0x30;
static uint8_t* cb_find_hpi(uint8_t* lo, uint8_t* hi) {
    static uint8_t b[32], m[32]; static int n = 0; if (!n) n = parse_sig(kHpiFnSig, b, m, sizeof b);
    for (uint8_t* p = scan_seg(lo, hi, b, m, n); p; p = scan_seg(p + 1, hi, b, m, n)) {
        if (p + kHpiSiteOff + 16 > hi) break;
        const uint32_t* s = (const uint32_t*)(p + kHpiSiteOff);
        if (s[0] == 0x58000050u) return p + kHpiSiteOff;                       // already hooked
        bool ok = (s[0] & 0xFFFFFFE0u) == 0x79402020u                           // LDRH Wa,[X1,#0x10]
               && (s[1] & 0xFFFFFFE0u) == 0xF9400420u                           // LDR  Xb,[X1,#8]
               && !hu::is_pcrel(s[2])
               && (s[3] & 0xFFFFFFE0u) == 0x79004000u                           // STRH Wa,[X0,#0x20]
               && (s[3] & 31u) == (s[0] & 31u);
        if (ok) return p + kHpiSiteOff;
    }
    return nullptr;
}
static uint8_t* find_hpi() { return for_each_exec_seg(cb_find_hpi); }

static void apply_hpi(uint8_t* loco, CmdBlock* cmd) {
    (void)loco;                                    // self-locates now
    uint8_t* fn = find_hpi();
    if (!fn) { LOGW("hpi: HsrPlayerInput_vf4 sig not found (build drift) — left stock");
        feat_report("input-capture", false, "HsrPlayerInput sig not found (drift)"); return; }
    if (*(volatile uint32_t*)fn == 0x58000050u) { LOGW("hpi already hooked — skipping"); return; }
    uintptr_t cont = (uintptr_t)fn + 16;           // resume after the 4 relocated insns
    uint32_t c[16]; int n = 0;
    int ldrcmd=n++;                      // LDR X16,[PC,#cmdq]
    c[n++]=0xF9004200u;                  // STR X0,[X16,#128]   cmd.hpi_addr = HsrPlayerInput
    memcpy(&c[n], fn, 16); n+=4;         // the 4 originals, verbatim (all register-relative)
    c[n++]=0x58000050u;                  // LDR X16,[PC,#8]
    c[n++]=0xD61F0200u;                  // BR X16 -> site+16
    c[n++]=(uint32_t)(cont & 0xFFFFFFFFu); c[n++]=(uint32_t)((uint64_t)cont>>32);
    int cmdq=n; c[n++]=(uint32_t)((uintptr_t)cmd & 0xFFFFFFFFu); c[n++]=(uint32_t)((uint64_t)(uintptr_t)cmd>>32);
    c[ldrcmd]=LDR_XLIT(16, cmdq-ldrcmd);
    if (install_hook(fn, c, n)) { LOGI("HPI: HsrPlayerInput_vf4@0x%" PRIxPTR " hooked (capture component)", (uintptr_t)fn);
        feat_report("input-capture", true, "raw controller buttons -> jump bind"); }
    else                        { LOGW("hpi: install failed (left stock)");
        feat_report("input-capture", false, "HsrPlayerInput_vf4 sig not hooked"); }
}

// ============================================================================
//  FEATURE 2 + 3 — locomotion detour: unlimited jump (default) + fly + player-ctl
//  POST-detour: run the ORIGINAL update, THEN (a) bake numAirJumps/jumpInitVel into
//  the config for jump/fly, and (b) overwrite the locomotion OUTPUT (a3+176 move
//  delta) for teleport/walk. config=*(a2+400); a2 saved in X19, a3 in X20.
// ============================================================================
static void apply_locomotion(uint8_t* lf, CmdBlock* cmd, bool wantJump, bool wantFly, float flyvel) {
    uintptr_t cont = (uintptr_t)lf + 16;
    uint32_t c[128]; int n = 0; int ldrGate = -1;
    // X19/X20 are callee-saved; the original update preserves them across its body, so we capture a2/a3
    // into X19/X20 before the BL and read them back after. The original prologue (relocated below) is what
    // pushes/restores X19/X20 — but since WE clobber them before that prologue runs, we save/restore X19/X20
    // ourselves on a small private frame here (X30 too, for our own RET).
    c[n++]=0xD10083FFu;                  // SUB SP,SP,#32   (32B frame: X30 + X19 + X20 must NOT overlap)
    c[n++]=0xA90053F3u;                  // STP X19,X20,[SP,#0]  X19@SP+0, X20@SP+8
    c[n++]=0xF9000BFEu;                  // STR X30,[SP,#16]  save real LR (was [SP,#8] -> X20 clobbered it = crash)
    c[n++]=0xAA0103F3u;                  // MOV X19,X1         X19 = a2 (controller state -> config)
    c[n++]=0xAA0203F4u;                  // MOV X20,X2         X20 = a3 (locomotion output)
    int bl=n++;                          // BL origcall (patched) — run the original update body
    // ---- post: config = *(a2+400) = *(X19+400); apply jump/fly each frame ----
    //      The stores happen HERE, in the frame that just used the config, never from another
    //      thread: the config object is freed and its memory reused when the environment goes
    //      away, and a pointer captured in an earlier frame then points into something else (a
    //      delayed write of 9999 landed in a std::vector's begin pointer and crashed the shell).
    //      They are also gated on cmd.cfg_ok, which the worker sets only after it has read the
    //      live values back and they look like a jump velocity and a jump count.
    //      The VALUES come from the command block (cmd.naj_p1 / cmd.jumpvel_bits), not from
    //      constants baked into the trampoline, so the control panel / bridge `set` can change
    //      jump strength and air jumps while the shell runs.
    (void)wantJump; (void)wantFly; (void)flyvel;
    {
        ldrGate=n++;                     // LDR X10,[PC,#cmdq] (patched)
        c[n++]=LDR_W(11,10,144);         // W11 = cmd.cfg_ok
        int cbzG=n++;                    // CBZ W11, skip_cfg
        c[n++]=0xF9400000u | (uint32_t)((400>>3)<<10) | (19u<<5) | 9u;  // LDR X9,[X19,#400]  config
        int cbzJ=n++;                    // CBZ X9, skip_cfg
        c[n++]=LDR_W(11,10,152);         // W11 = cmd.naj_p1
        c[n++]=CBZ_W(11,3);              //   0 -> leave numAirJumps
        c[n++]=0x5100056Bu;              // SUB W11,W11,#1
        c[n++]=STR_W(11,9,44);           // config.numAirJumps = W11
        c[n++]=LDR_W(11,10,156);         // W11 = cmd.jumpvel_bits
        c[n++]=CBZ_W(11,2);              //   0 -> leave jumpInitialVelocity
        c[n++]=STR_W(11,9,32);           // config.jumpInitialVelocity = W11
        int skipJ=n; c[cbzJ]=0xB4000000u | (((uint32_t)(skipJ-cbzJ)&0x7FFFFu)<<5) | 9u;   // CBZ X9 (64-bit: it is a pointer)
        c[cbzG]=CBZ_W(11, skipJ-cbzG);
    }
    // ---- player-ctl: cmd is mmap'd; X10 = &cmd from an LDR-literal ----
    int ldr10=n++;                       // LDR X10,[PC,#cmdq] (patched)
    c[n++]=LDR_W(9,10,28); c[n++]=0x11000529u; c[n++]=STR_W(9,10,28); // cmd.tick++
    c[n++]=0xF9001954u;                  // STR X20,[X10,#48]   cmd.a3_addr = a3 (probe jump-button bytes)
    c[n++]=0xF940CA6Bu;                  // LDR X11,[X19,#400]  config = *(a2+400)
    c[n++]=0xF900294Bu;                  // STR X11,[X10,#80]   cmd.cfg_addr = config (probe numAirJumps/jumpInitVel)
    c[n++]=0xF940C26Bu;                  // LDR X11,[X19,#384]  v5 = *(a2+384)
    c[n++]=0xF940796Bu;                  // LDR X11,[X11,#240]  v10 = *(v5+240) = character controller
    c[n++]=0xF9002D4Bu;                  // STR X11,[X10,#88]   cmd.cc_addr = v10 (probe vy field)
    c[n++]=0xF9003153u;                  // STR X19,[X10,#96]   cmd.a2_addr = a2 (probe jump mode-gate flags)
    // SYNCHRONOUS a2 button probe (a2 is transient — read it here where X19=a2 is valid): pack 4 candidate
    // flag bytes into cmd.jbtn @124..127 = [a2+144, a2+160, a2+192, a2+208] to find which tracks the jump button.
    c[n++]=0x3902426Bu; c[n++]=0x3901F14Bu;   // LDRB W11,[X19,#144] ; STRB W11,[X10,#124]
    c[n++]=0x3902826Bu; c[n++]=0x3901F54Bu;   // LDRB W11,[X19,#160] ; STRB W11,[X10,#125]
    c[n++]=0x3903026Bu; c[n++]=0x3901F94Bu;   // LDRB W11,[X19,#192] ; STRB W11,[X10,#126]
    c[n++]=0x3903426Bu; c[n++]=0x3901FD4Bu;   // LDRB W11,[X19,#208] ; STRB W11,[X10,#127]
    c[n++]=LDR_W(11,20,144); c[n++]=STR_W(11,10,32);   // cmd.curpos[0] = a3+144 (live x)
    c[n++]=LDR_W(11,20,148); c[n++]=STR_W(11,10,36);   // cmd.curpos[1] = y
    c[n++]=LDR_W(11,20,152); c[n++]=STR_W(11,10,40);   // cmd.curpos[2] = z
    c[n++]=LDR_W(9,10,0);                // W9 = tp_pending
    int cbz=n++;                         // CBZ W9, skip
    // teleport: one-frame delta a3+176 = cmd.tp - a3+144(current) -> caller integrates -> instant (no fall)
    // (X10=&cmd, X20=a3). s12=cmd.tp.<axis>; s11=a3.<axis>(current); FSUB; store delta to a3+176/180/184.
    c[n++]=0xBD40054Cu; c[n++]=0xBD40928Bu; c[n++]=0x1E2B398Bu; c[n++]=0xBD00B28Bu; // x -> a3+176
    c[n++]=0xBD40094Cu; c[n++]=0xBD40968Bu; c[n++]=0x1E2B398Bu; c[n++]=0xBD00B68Bu; // y -> a3+180
    c[n++]=0xBD400D4Cu; c[n++]=0xBD409A8Bu; c[n++]=0x1E2B398Bu; c[n++]=0xBD00BA8Bu; // z -> a3+184
    c[n++]=STR_W(31,10,0);               // cmd.tp_pending = 0 (one-shot)
    int skip=n; c[cbz]=CBZ_W(9, skip-cbz);
    // walk: overwrite the OUTPUT per-frame move delta a3+176 the caller integrates
    c[n++]=LDR_W(9,10,16);               // W9 = walk_on
    int cbzw=n++;                        // CBZ W9, skip_walk
    c[n++]=LDR_W(11,10,20); c[n++]=STR_W(11,20,176);   // a3+176 delta.x = walk[0]
    c[n++]=STR_W(31,20,180);                           // a3+180 delta.y = 0
    c[n++]=LDR_W(11,10,24); c[n++]=STR_W(11,20,184);   // a3+184 delta.z = walk[1]
    int skipw=n; c[cbzw]=CBZ_W(9, skipw-cbzw);
    // ── MOONJUMP (post): pulse the game's OWN jump velocity. cc = *(*(a2+384)+240) = character controller;
    //    cc+76 = vertical velocity vy (probe-confirmed: +8 on jump, -10.97 falling). While the jump button
    //    a3+97 is held, set vy = jumpInitVel (config+32, =8.0) EVERY frame -> constant rise at the default
    //    jump strength; release -> we stop -> the game's gravity resumes. NO gravity/position hack. moon_on. ──
    c[n++]=LDR_W(9,10,56);               // W9 = cmd.moon_on
    int j1=n++;                          // CBZ W9, skip_moon
    c[n++]=0x39418689u;                  // LDRB W9,[X20,#97]   a3+97 (jump held)
    int j2=n++;                          // CBZ W9, skip_moon
    c[n++]=0xF940C26Bu;                  // LDR X11,[X19,#384]  v5 = *(a2+384)
    int j3=n++;                          // CBZ X11, skip_moon
    c[n++]=0xF940796Bu;                  // LDR X11,[X11,#240]  cc = *(v5+240) = character controller
    int j4=n++;                          // CBZ X11, skip_moon
    c[n++]=0xF940CA6Cu;                  // LDR X12,[X19,#400]  config = *(a2+400)
    int j5=n++;                          // CBZ X12, skip_moon
    c[n++]=0xB940218Du;                  // LDR W13,[X12,#32]   W13 = jumpInitVel (8.0)
    c[n++]=0xB9004D6Du;                  // STR W13,[X11,#76]   cc+76 (vy) = jumpInitVel  -> PULSE the jump
    int mSkip=n;
    c[j1]=CBZ_W(9, mSkip-j1);
    c[j2]=CBZ_W(9, mSkip-j2);
    c[j3]=0xB4000000u | (((uint32_t)(mSkip-j3)&0x7FFFFu)<<5) | 11u;   // CBZ X11, skip_moon
    c[j4]=0xB4000000u | (((uint32_t)(mSkip-j4)&0x7FFFFu)<<5) | 11u;   // CBZ X11, skip_moon
    c[j5]=0xB4000000u | (((uint32_t)(mSkip-j5)&0x7FFFFu)<<5) | 12u;   // CBZ X12, skip_moon
    c[n++]=0xF9400BFEu;                  // LDR X30,[SP,#16]    restore real LR
    c[n++]=0xA94053F3u;                  // LDP X19,X20,[SP,#0] restore X19,X20
    c[n++]=0x910083FFu;                  // ADD SP,SP,#32
    c[n++]=0xD65F03C0u;                  // RET -> the real caller
    int orig=n; c[bl]=0x94000000u | ((uint32_t)(orig-bl) & 0x3FFFFFFu);   // BL origcall
    memcpy(&c[n], lf, 16); n+=4;         // relocated prologue (4 SP-rel insns)
    c[n++]=0x58000049u;                  // LDR X9,[PC,#8]
    c[n++]=0xD61F0120u;                  // BR  X9 -> fn+16 (rest of original; its RET returns to 'post')
    c[n++]=(uint32_t)(cont&0xFFFFFFFFu); c[n++]=(uint32_t)((uint64_t)cont>>32);     // .quad fn+16
    int cmdq=n;
    c[n++]=(uint32_t)((uintptr_t)cmd&0xFFFFFFFFu); c[n++]=(uint32_t)((uint64_t)(uintptr_t)cmd>>32); // .quad cmd
    c[ldr10]=LDR_XLIT(10, cmdq-ldr10);
    if (ldrGate >= 0) c[ldrGate]=LDR_XLIT(10, cmdq-ldrGate);
    if (install_hook(lf, c, n)) {
        LOGI("LOCOMOTION: update@0x%" PRIxPTR " hooked — player-ctl=armed (config writes inline: unlimjump=%d fly=%d)",
             (uintptr_t)lf, wantJump?1:0, wantFly?1:0);
        feat_report("locomotion", true, "update hooked: pos capture + teleport/walk delta");
        feat_report("player-ctl", true, "teleport/walk/rotate (hsr.tp/walk/rot)");
    } else {
        LOGW("locomotion: install failed (left stock)");
        feat_report("locomotion", false, "SlideLocomotion update sig not hooked");
    }
}

// ============================================================================
//  FEATURE 5 — CRASHPROOF wrapper around AssetManager_initLoadedAsset.
//
//  We install a jump at the entry to our C++ wrapper cp_initLoadedAsset. The
//  wrapper BL-calls ORIG (a thunk that runs the relocated original prologue then
//  BRs to fn+16) inside a try/catch. Because the relocated prologue saves OUR
//  return address (x30, set by the BL) into the exact stack slot the original's
//  CFI describes, libshell's intact unwind tables let a std::length_error thrown
//  deep in a Meta initializer unwind across ORIG's frame into our catch. We log
//  + return 0xDB (low byte = (uint8_t)-25, the graceful "asset failed" code the
//  No-AssetInitializer path returns) so the env loads MINUS the bad mesh.
//
//  Signature: 10 args matching the IDA decompile (fastcall over x0..x7 + stack).
//  We only TOUCH a2 (**a2 = the asset obj; AssetId = 3 u64 @ +8) for logging; all
//  args are forwarded byte-identically to ORIG.
// ============================================================================
typedef uint64_t (*init_asset_t)(uint32_t, int64_t**, void**, int64_t,
                                 void*, size_t, int64_t, char, char, int64_t);
static init_asset_t g_orig_init_asset = nullptr;

// Walk the ARM64 frame-pointer chain from the live X29 and log every return
// address that lands inside libshell (= the throwing initializer + its callers).
static void log_libshell_backtrace() {
#if defined(__aarch64__)
    uintptr_t fp;
    __asm__ volatile("mov %0, x29" : "=r"(fp));   // our wrapper's frame pointer
    for (int i = 0; i < 16 && fp; ++i) {
        if (fp & 0xF) break;                                  // unaligned -> stop
        uintptr_t ret  = *(uintptr_t*)(fp + 8);
        uintptr_t next = *(uintptr_t*)(fp + 0);
        if (g_libLo && ret >= g_libLo && ret < g_libHi)
            LOGE("BT#%d libshell+0x%zx", i, (size_t)(ret - g_libLo));
        if (next <= fp) break;                                // chain must climb
        fp = next;
    }
#endif
}

extern "C" uint64_t cp_initLoadedAsset(uint32_t a1, int64_t** a2, void** a3, int64_t a4,
                                       void* src, size_t n, int64_t a7, char a8, char a9, int64_t a10) {
    try {
        return g_orig_init_asset(a1, a2, a3, a4, src, n, a7, a8, a9, a10);
    } catch (const std::exception& e) {
        uint64_t* asset = (a2 && *a2) ? (uint64_t*)**a2 : nullptr;   // **a2 = asset obj; AssetId = 3 u64 @ +8
        if (asset)
            LOGE("CRASHPROOF: asset-init threw '%s' -> SKIPPING. AssetId=%llx:%llx:%llx",
                 e.what(), (unsigned long long)asset[1], (unsigned long long)asset[2], (unsigned long long)asset[3]);
        else
            LOGE("CRASHPROOF: asset-init threw '%s' -> SKIPPING (no asset ptr)", e.what());
        log_libshell_backtrace();
        return 0xDBuLL;   // low byte = (uint8_t)-25 = graceful "asset failed"
    } catch (...) {
        LOGE("CRASHPROOF: asset-init threw UNKNOWN -> SKIPPING");
        log_libshell_backtrace();
        return 0xDBuLL;
    }
}

// Build the ORIG thunk (relocated prologue + BR fn+16) and redirect fn entry to
// cp_initLoadedAsset. Same mprotect/clear-cache mechanism as install_hook.
static void apply_crashproof(uint8_t* fn) {
    size_t PG = (size_t)sysconf(_SC_PAGESIZE);
    // ORIG thunk: 4 relocated prologue insns + LDR X16,[PC,#8] + BR X16 + .quad fn+16
    void* thunk = mmap(nullptr, PG, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (thunk == MAP_FAILED) { LOGW("crashproof: thunk mmap failed (left stock)"); return; }
    uint32_t t[8]; int tn = 0;
    memcpy(t, fn, 16); tn = 4;                   // relocated prologue (4 SP-rel insns, position-independent)
    t[tn++] = 0x58000050u;                       // LDR X16,[PC,#8]
    t[tn++] = 0xD61F0200u;                       // BR  X16
    uintptr_t cont = (uintptr_t)fn + 16;
    t[tn++] = (uint32_t)(cont & 0xFFFFFFFFu);
    t[tn++] = (uint32_t)((uint64_t)cont >> 32);
    memcpy(thunk, t, (size_t)tn * 4);
    mprotect(thunk, PG, PROT_READ|PROT_EXEC);
    __builtin___clear_cache((char*)thunk, (char*)thunk + tn * 4);
    g_orig_init_asset = (init_asset_t)thunk;

    // Overwrite fn[0..15] with an absolute jump to cp_initLoadedAsset.
    uintptr_t tw = (uintptr_t)&cp_initLoadedAsset;
    uint32_t jmp[4] = { 0x58000050u, 0xD61F0200u, (uint32_t)(tw & 0xFFFFFFFFu), (uint32_t)((uint64_t)tw >> 32) };
    uintptr_t a = (uintptr_t)fn & ~(uintptr_t)(PG-1);
    uintptr_t b = ((uintptr_t)fn + 16 + PG - 1) & ~(uintptr_t)(PG-1);
    if (mprotect((void*)a, b-a, PROT_READ|PROT_WRITE|PROT_EXEC) != 0) { LOGW("crashproof: mprotect failed (left stock)"); return; }
    memcpy(fn, jmp, 16);
    mprotect((void*)a, b-a, PROT_READ|PROT_EXEC);
    __builtin___clear_cache((char*)fn, (char*)fn + 16);
    LOGI("CRASHPROOF: initLoadedAsset@0x%" PRIxPTR " wrapped (orig-thunk@%p) libshell[0x%" PRIxPTR "..0x%" PRIxPTR "]",
         (uintptr_t)fn, thunk, g_libLo, g_libHi);
    feat_report("crashproof", true, "bad-mesh asset-init try/catch");
}

// ============================================================================
//  FEATURE 3 — the GAME's own teleport: post a {x,y,z,yaw, type=35} message to
//  g_ShellApp's TypedMessageQueue with kind=98. g_ShellApp + TypedMessageQueue
//  are pattern-resolved; operator new via dlsym(_Znwm) (always exported in-process).
// ============================================================================
typedef void* (*op_new_t)(size_t);
typedef void  (*tmq_post_t)(void*, int*, void*);

static uint8_t*  g_shellApp_ptr = nullptr;     // &g_ShellApp (the global slot)
static op_new_t  g_op_new       = nullptr;
static tmq_post_t g_tmq_post    = nullptr;

static bool resolve_teleport() {
    uint8_t* tp = find_sig(kTpSig);
    // libshell 210 no longer contains nativeTeleportToCoordinates at all (neither the JNI name nor
    // the "teleportToCoordinates" handler string is in the binary), so there is nothing to
    // re-anchor there: hsr.tp / hsr.rot (teleport WITH facing yaw) are unavailable on that build.
    // Position teleport is unaffected — the bridge `warp` drives the locomotion hook's delta.
    if (!tp) { LOGW("teleport: nativeTeleportToCoordinates not present in this libshell (use the bridge `warp`)");
               feat_report("teleport", false, "message teleport absent in this libshell; use `warp` (no yaw)"); return false; }
    g_shellApp_ptr = resolve_adrp_global(tp + kTpAdrpOff);     // ADRP@tp+8, LDR@tp+12
    uint8_t* bl = tp + 0x94;
    uint32_t insn = *(uint32_t*)bl;
    if ((insn & 0xFC000000u) != 0x94000000u) { LOGW("teleport: queue BL mismatch"); feat_report("teleport", false, "queue BL mismatch"); return false; }
    int64_t imm = (int64_t)(insn & 0x03FFFFFFu); if (imm & 0x02000000) imm |= ~0x03FFFFFFLL;
    uint8_t* tmq = bl + (imm << 2);
    g_tmq_post = (tmq_post_t)tmq;
    g_op_new = (op_new_t)dlsym(RTLD_DEFAULT, "_Znwm");          // operator new(size_t)
    if (!g_op_new) { LOGW("teleport: dlsym(_Znwm) failed"); feat_report("teleport", false, "dlsym(_Znwm) failed"); return false; }
    LOGI("teleport: &g_ShellApp@0x%" PRIxPTR " tmq@0x%" PRIxPTR " op_new@%p",
         (uintptr_t)g_shellApp_ptr, (uintptr_t)tmq, (void*)g_op_new);
    feat_report("teleport", true, "hsr.tp/hsr.rot -> ShellApp msg");
    return true;
}
extern "C" int aio_teleport_yaw(float x, float y, float z, float yaw);   // HomeLocomotionSystem path (below)
static void post_teleport(float x, float y, float z, float yaw) {
    if (aio_teleport_yaw(x, y, z, yaw)) return;                 // preferred on every build
    if (!g_shellApp_ptr || !g_tmq_post || !g_op_new) return;    // ShellApp message: 206 only
    uintptr_t app = *(volatile uintptr_t*)g_shellApp_ptr;       // g_ShellApp
    if (!app) return;
    void* queue = *(void**)(app + 16);                          // *(g_ShellApp+16)
    if (!queue) return;
    uint8_t* msg = (uint8_t*)g_op_new(120);
    if (!msg) return;
    memset(msg, 0, 120);
    *(float*)(msg+0)=x; *(float*)(msg+4)=y; *(float*)(msg+8)=z; *(float*)(msg+12)=yaw;
    *(int*)(msg+112)=34;                                        // v206 message type
    int kind=104;
    g_tmq_post(queue, &kind, msg);                              // ShellApp consumes + frees msg
}
// NOTE: unlocking the built-in HIDDEN MENUS (ShellConfig entitlement flags) now lives in
// its OWN feature TU — features/unlock.cpp (LOG_TAG "QuestUngater") — spawned by the
// orchestrator. It resolves g_ShellApp independently so it doesn't depend on teleport.

// ============================================================================
//  FEATURE 4 — verbose logs + debug-UI globals (pattern-resolved, no fixed offset)
// ============================================================================
static void apply_verbose() {
    // Pattern-resolved where the accessor still exists; otherwise the per-build table. No table
    // entry = leave the level alone (the old fallback added a 206 offset to the lowest VrShell.apk
    // mapping, which is not libshell's base, and poked whatever byte was there).
    uint8_t* fn = find_sig(kLogSig);
    uint8_t* g = fn ? resolve_adrp_global(fn + kLogAdrpOff) : nullptr;
    if (!g) {
        uint8_t* base = nullptr; uint8_t* far_fn = find_far();
        const lsb::Build* bld = far_fn ? lsb::identify(far_fn, &base) : nullptr;
        if (bld && bld->loglevel) g = base + bld->loglevel;
    }
    if (!g) {
        // No global to poke on this build. The shell's own switch is the DynamicConfig key
        // "debug.logLevel", which it reads from the system property of the same name when it
        // starts — so set that instead. It takes effect on the NEXT shell start.
        char cur[PROP_VALUE_MAX] = {0}; __system_property_get("debug.logLevel", cur);
        if (!strcmp(cur, "Verbose")) { feat_report("verbose", true, "debug.logLevel=Verbose (property)"); return; }
        int rc = __system_property_set("debug.logLevel", "Verbose");
        LOGI("VERBOSE-LOGS: setprop debug.logLevel Verbose rc=%d (applies at the next shell start)", rc);
        feat_report("verbose", rc == 0, rc == 0 ? "debug.logLevel=Verbose set; applies at next shell start"
                                                 : "could not set debug.logLevel (run: setprop debug.logLevel Verbose)");
        return;
    }
    wr8(g, 5);                                                  // logLevel byte 3 -> 5 (unhide DEBUG)
    LOGI("VERBOSE-LOGS: logLevel global@0x%" PRIxPTR " = 5", (uintptr_t)g);
    feat_report("verbose", true, "logLevel=5 (DEBUG unhidden)");
}
static void apply_debugui() {
    // Builds in the table: flip the default of the DynamicConfig<bool> "debugui.enabled" object
    // (found from the registration code that names it). serverEnabled / connectOnStart already
    // default to true and localPort to 9887 there, so only `enabled` needs changing.
    {
        uint8_t* base = nullptr; uint8_t* far_fn = find_far();
        const lsb::Build* bld = far_fn ? lsb::identify(far_fn, &base) : nullptr;
        if (bld && bld->dbgui_enabled) {
            uint8_t* v = base + bld->dbgui_enabled + bld->dbgui_value_off;
            wr8(v, 1);
            LOGI("DEBUG-UI: debugui.enabled default @0x%" PRIxPTR " = 1 (NetImgui port 9887 unless overridden)", (uintptr_t)v);
            feat_report("debug-UI", true, "debugui.enabled=1 (in-headset ImGui; NetImgui :9887)");
            return;
        }
    }
    uint8_t* fn = find_sig(kImguiSig);
    if (!fn) { LOGW("debugui: ImGuiRenderSystem_register sig not found"); feat_report("debug-UI", false, "ImGuiRenderSystem_register sig not found"); return; }
    uint8_t* anchor = resolve_adrp_global(fn + kImguiAdrpOff);  // debugui.enabled global (0x29C59D0)
    wr32(anchor + kDuEnabledD + 8, 1);                          // debugui.enabled
    wr32(anchor + kDuServerD  + 8, 1);                          // debugui.serverEnabled
    wr32(anchor + kDuConnectD + 8, 1);                          // debugui.connectOnStart
    wr32(anchor + kDuPortD    + 8, 8888);                       // debugui.localPort
    LOGI("DEBUG-UI: anchor@0x%" PRIxPTR " enabled/server/connect=1 localPort=8888", (uintptr_t)anchor);
    feat_report("debug-UI", true, "in-headset ImGui + NetImgui :8888");
}

// FEATURE 5: install the crashproof wrapper NOW (synchronous). The asset-init
// dispatch is present the moment libshell is mapped, and the throwing env-load on
// HSR:Async happens within ~1s of the fork — so we MUST hook before returning to
// the app, ahead of any worker-thread scheduling delay. Returns true if hooked (or
// already hooked). Bounded short retry in case libshell isn't fully mapped yet.
static bool g_cp_done = false;
static bool install_crashproof_now() {
    if (g_cp_done) return true;
    for (int i = 0; i < 40; ++i) {                // ~2s max; normally hits first try
        uint8_t* af = find_init_asset();
        if (af) {
            if (*(volatile uint32_t*)af == 0x58000050u) { LOGW("crashproof already hooked — skipping"); }
            else { capture_lib_range(); apply_crashproof(af); }
            g_cp_done = true; return true;
        }
        usleep(50 * 1000);
    }
    return false;
}

// MOONJUMP high-frequency velocity writer: the locomotion hook writes vy (cc+76) but the character
// controller's physics step runs AFTER it and overwrites the value. This thread re-writes vy = jumpInitVel
// ~600Hz while the jump button (a3+97) is held, so writes land AFTER the physics step too -> velocity holds
// -> continuous rise at the game's own jump strength. cc/a3/cfg pointers are refreshed each frame by the hook.
static CmdBlock* g_moon_cmd = nullptr;

// ── ctl-server bridges (rendertrace TU serves 127.0.0.1:27042 in the SAME .so) ──────────────────────────
// The AIO moonjump owns the locomotion hook, so ITS cmd block holds the live player pos (curpos) and the
// no-gravity flag. Expose them so the socket `nogravity`/`playerpos` commands drive the real state.
extern "C" void aio_set_nogravity(int on) {
    if (g_moon_cmd) g_moon_cmd->nogravity = on ? 1u : 0u;
    // ALSO update the prop so the worker's `hsr.nogravity` poll agrees — otherwise the poll (edge/level)
    // would overwrite this socket-set value back on its next 66ms tick and the player would fall again.
    __system_property_set("hsr.nogravity", on ? "1" : "0");
}
extern "C" int  aio_get_nogravity()       { return g_moon_cmd ? (int)g_moon_cmd->nogravity : -1; }
// ROBUST arbitrary teleport: drive the loco trampoline's tp_pending/tp[] — the hook turns it into a ONE-FRAME
// a3+176 locomotion delta the game integrates itself (moves to EXACT xyz, no navmesh/teleport-target validation
// and no fall), unlike post_teleport's game teleport MESSAGE which the shell rejects for off-target/arbitrary
// coords (= "the gizmo only tracks, won't move the player"). Returns 1 if the loco hook is armed (else 0 =
// "MOVE once on the headset so the loco context is captured"). Auto-clears when the hook consumes it next frame.
extern "C" int  aio_set_tp(float x, float y, float z) {
    if (!g_moon_cmd) return 0;
    g_moon_cmd->tp[0]=x; g_moon_cmd->tp[1]=y; g_moon_cmd->tp[2]=z;
    g_moon_cmd->tp_pending = 1u;
    return (int)g_moon_cmd->tick > 0 ? 1 : 0;   // tick>0 => the loco hook is live (will apply the delta)
}
extern "C" int  aio_get_curpos(float out[3]) {   // returns tick (0 = env not rendering / pos stale), fills feet xyz
    if (!g_moon_cmd) return -1;
    out[0]=g_moon_cmd->curpos[0]; out[1]=g_moon_cmd->curpos[1]; out[2]=g_moon_cmd->curpos[2];
    return (int)g_moon_cmd->tick;
}
static void* moon_pulse_thread(void*) {
    LOGI("moonjump pulse thread started");
    for (;;) {
        CmdBlock* cmd = g_moon_cmd;
        if (cmd && cmd->moon_on && cmd->cc_addr && cmd->a3_addr
            && *(volatile uint8_t*)(cmd->a3_addr + 97)) {            // jump held
            float jiv = cmd->cfg_addr ? *(volatile float*)(cmd->cfg_addr + 32) : 8.0f;
            *(volatile float*)(cmd->cc_addr + 76) = jiv;             // vy = jumpInitVel
        }
        usleep(1500);   // ~666 Hz
    }
    return nullptr;
}

// ============================================================================
//  TELEPORT WITH FACING — HomeLocomotionSystem::teleport(x, y, z, yaw), via RTTI.
//
//  The old path replicated nativeTeleportToCoordinates (a ShellApp queue message). That JNI
//  entry and its handler were removed in libshell 210, and its message layout had already
//  changed once (205 -> 206). The shell's own locomotion system still has the operation as a
//  virtual:   void HomeLocomotionSystem::teleport(float x, float y, float z, float yawRad)
//  It checks that the environment is active and supports locomotion, enables translation and
//  rotation on the player's TeleportComponent and fills in position + a yaw quaternion — the
//  same thing the message handler ended up doing.
//
//  Nothing here is a fixed address. libshell keeps RTTI, so at runtime:
//    typeinfo name "20HomeLocomotionSystem" -> typeinfo -> vtable (offset-to-top 0)
//    slot 7  = the system's per-frame update (every System overrides slot 7; the dumper hooks
//              SkeletonSystem's the same way). Hooked to capture `this` and to run a queued
//              teleport on the shell's own thread.
//    slot 37 = teleport on 206 and 210. The slot is CONFIRMED by content (the function takes
//              yaw in S3 and halves it: FMOV S8,S3 ... FMOV S0,#0.5) and searched for among
//              the neighbouring slots if a future build shifts the table.
// ============================================================================
typedef void (*hls_tp_t)(void* self, float x, float y, float z, float yaw);
static uint64_t          g_hls_vt    = 0;        // address the objects carry in their first word
static hls_tp_t          g_hls_tp    = nullptr;
static volatile uint64_t g_hls_this  = 0;
static volatile uint32_t g_hls_ticks = 0;
static struct { volatile int pending; volatile float x, y, z, yaw; } g_tpq;

extern "C" __attribute__((used))
void aio_hls_cb(uint64_t self, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t) {
    if (!self || *(volatile uint64_t*)self != g_hls_vt) return;      // slot 7 may be shared with a sibling system
    g_hls_this = self; g_hls_ticks++;
    if (g_tpq.pending && g_hls_tp) {
        g_tpq.pending = 0;
        g_hls_tp((void*)self, g_tpq.x, g_tpq.y, g_tpq.z, g_tpq.yaw);
    }
}
// Queue a teleport for the next locomotion-system update. 0 = the system is not resolved or
// has not ticked yet (no environment up), so the caller can fall back or report it.
extern "C" int aio_teleport_yaw(float x, float y, float z, float yaw) {
    if (!g_hls_tp || !g_hls_ticks) return 0;
    g_tpq.x = x; g_tpq.y = y; g_tpq.z = z; g_tpq.yaw = yaw; g_tpq.pending = 1;
    return 1;
}

static bool hls_looks_like_teleport(const uint8_t* fn) {
    bool half = false, yaw = false;
    for (int i = 0; i < 64; ++i) {
        uint32_t w = *(const uint32_t*)(fn + i * 4);
        if (w == 0x1E2C1000u) half = true;                           // FMOV S0,#0.5
        if (w == 0x1E204068u) yaw = true;                            // FMOV S8,S3
        if (w == 0xD65F03C0u && i > 8 && !(half && yaw)) break;      // first RET without both -> not it
    }
    return half && yaw;
}

static bool resolve_hls() {
    uint8_t* base = nullptr; uint8_t* far_fn = find_far();
    // The load bias: from the table when the build is known, otherwise the ELF header found by
    // walking back page by page from the anchor (the first PT_LOAD is one contiguous mapping).
    if (!far_fn) return false;
    if (!lsb::identify(far_fn, &base)) {
        uintptr_t p = (uintptr_t)far_fn & ~(uintptr_t)0xFFF; uint8_t m[4];
        for (int i = 0; i < 0x4000 && !base; ++i, p -= 0x1000) {
            if (!lsb::safe_rd(p, m, 4)) break;
            if (!memcmp(m, "\x7f" "ELF", 4)) base = (uint8_t*)p;
        }
        if (!base) return false;
    }
    const Elf64_Ehdr* eh = (const Elf64_Ehdr*)base;
    const Elf64_Phdr* ph = (const Elf64_Phdr*)(base + eh->e_phoff);
    uint8_t *xLo = nullptr, *xHi = nullptr; struct { uint8_t* lo; uint8_t* hi; } rw[4]; int nrw = 0;
    for (int i = 0; i < eh->e_phnum; ++i) {
        if (ph[i].p_type != PT_LOAD) continue;
        uint8_t* lo = base + ph[i].p_vaddr; uint8_t* hi = lo + ph[i].p_filesz;
        if (ph[i].p_flags & PF_X) { xLo = lo; xHi = hi; }
        else if (nrw < 4) { rw[nrw].lo = lo; rw[nrw].hi = hi; nrw++; }
    }
    if (!xLo || !nrw) return false;
    static const char kName[] = "\0" "20HomeLocomotionSystem";      // leading NUL: not a suffix of a longer name
    const uint8_t* nm = (const uint8_t*)memmem(xLo, (size_t)(xHi - xLo), kName, sizeof kName);
    if (!nm) { feat_report("teleport", false, "HomeLocomotionSystem RTTI name not found"); return false; }
    uint64_t name = (uint64_t)(nm + 1);
    auto in_x = [&](uint64_t v) { return v >= (uint64_t)xLo && v < (uint64_t)xHi && (v & 3) == 0; };
    for (int s = 0; s < nrw && !g_hls_vt; ++s)
        for (uint64_t* q = (uint64_t*)rw[s].lo + 1; q + 1 <= (uint64_t*)rw[s].hi && !g_hls_vt; ++q) {
            if (*q != name) continue;
            uint64_t ti = (uint64_t)(q - 1);                          // typeinfo = { vptr, name, ... }
            for (int t = 0; t < nrw && !g_hls_vt; ++t)
                for (uint64_t* v = (uint64_t*)rw[t].lo + 1; v + 48 <= (uint64_t*)rw[t].hi; ++v) {
                    if (*v != ti || v[-1] != 0) continue;             // vtable = { offset-to-top 0, typeinfo, slots... }
                    if (!in_x(v[1]) || !in_x(v[1 + 7])) continue;
                    g_hls_vt = (uint64_t)(v + 1); break;
                }
        }
    if (!g_hls_vt) { feat_report("teleport", false, "HomeLocomotionSystem vtable not found"); return false; }
    const uint64_t* vt = (const uint64_t*)g_hls_vt;
    int slot = -1;
    static const int order[] = { 37, 36, 38, 35, 39, 34, 40, 33, 41, 32, 42 };
    for (int cand : order) if (in_x(vt[cand]) && hls_looks_like_teleport((const uint8_t*)vt[cand])) { slot = cand; break; }
    if (slot < 0) { feat_report("teleport", false, "HomeLocomotionSystem::teleport slot not recognised"); return false; }
    uint8_t* upd = (uint8_t*)vt[7];
    const uint32_t* u = (const uint32_t*)upd;
    if (u[0] != 0x58000050u) {
        if (hu::is_pcrel(u[0]) || hu::is_pcrel(u[1]) || hu::is_pcrel(u[2]) || hu::is_pcrel(u[3]) ||
            !hu::install_entry_hook(upd, (void*)aio_hls_cb)) {
            feat_report("teleport", false, "HomeLocomotionSystem update (slot 7) not hookable"); return false; }
    }
    g_hls_tp = (hls_tp_t)vt[slot];
    LOGI("teleport: HomeLocomotionSystem vtable@0x%" PRIx64 " update@%p teleport=slot %d @%p",
         g_hls_vt, (void*)upd, slot, (void*)g_hls_tp);
    char d[96]; snprintf(d, sizeof d, "HomeLocomotionSystem::teleport (slot %d) x y z yaw", slot);
    feat_report("teleport", true, d);
    return true;
}

// ============================================================================
//  UNLIMITED JUMP / FLY — the locomotion config writes, validated.
//  config = *(a2+400) is captured each frame by the loco trampoline (cmd.cfg_addr).
//  jumpInitialVelocity = config+32 (float), forgiveness timer = +36 (float), numAirJumps =
//  config+44 (u32) — same on 206 and 210 (210 reads +0x24/+0x2C in a helper the update
//  calls with the config in X3). The trampoline stores them every frame; this gate makes
//  that conditional on the live values having been read back and found plausible once.
// ============================================================================
//  This function NEVER writes the config. It only decides whether the trampoline may
//  (cmd.cfg_ok): the pointer it sees was captured by an earlier frame and may already be
//  stale, so it is read through process_vm_readv, and only while the loco update is
//  ticking (the tick advanced since the previous look and again across the read).
static int g_cfg_state = 0;                       // 0 unverified, 1 ok, -1 rejected
static float    g_stock_jumpvel = 0.f;            // the game's own values, read before the first write,
static uint32_t g_stock_airjumps = 0;             // so "off"/"default" can put them back
static void apply_jump_cfg(CmdBlock* cmd, bool wantJump, bool wantFly, float flyvel) {
    static uint32_t lastTick = 0;
    if (g_cfg_state != 0) return;
    uint32_t t0 = cmd->tick; bool live = t0 != lastTick; lastTick = t0;
    uint64_t cfg = cmd->cfg_addr; if (!cfg || !live) return;
    float jiv = 0.f, forgive = 0.f; uint32_t naj = 0;
    if (!lsb::safe_rd(cfg + 32, &jiv, 4) || !lsb::safe_rd(cfg + 36, &forgive, 4) || !lsb::safe_rd(cfg + 44, &naj, 4)) return;
    if (cmd->cfg_addr != cfg) return;                                   // changed under us: look again next time
    char d[96]; snprintf(d, sizeof d, "jumpInitVel=%.2f forgiveness=%.2f numAirJumps=%u", jiv, forgive, naj);
    if (!(jiv > 0.2f && jiv < 500.0f) || !(forgive >= 0.0f && forgive < 30.0f) || naj > 64u) {
        g_cfg_state = -1;
        LOGW("unlimited-jump: config %s does not look like the locomotion config — NOT writing", d);
        feat_report("unlimited-jump", false, d); return;
    }
    g_stock_jumpvel = jiv; g_stock_airjumps = naj;
    g_cfg_state = 1; cmd->cfg_ok = 1u;
    LOGI("unlimited-jump: validated %s (unlimjump=%d fly=%d flyvel=%.1f) — per-frame writes enabled", d, wantJump?1:0, wantFly?1:0, flyvel);
    feat_report("unlimited-jump", true, d);
}

// ============================================================================
//  LIVE SETTINGS — one place the bridge (`set <name> <value>` / `get`) and therefore the
//  module's control-panel app change things while the shell runs. Each setting is applied to
//  the command block immediately and mirrored to persist.hsr.<name>, which is what the worker
//  reads on the next shell start, so a choice made in the panel survives restarts and reboots.
// ============================================================================
static void persist_setting(const char* name, const char* val) {
    char k[96]; snprintf(k, sizeof k, "persist.hsr.%s", name);
    __system_property_set(k, val);
}
extern "C" int aio_set(const char* name, float v) {
    CmdBlock* cmd = g_moon_cmd; if (!cmd || !name) return 0;
    char val[32]; snprintf(val, sizeof val, "%g", (double)v);
    if (!strcmp(name, "jumpvel")) {            // jump strength in m/s; 0 = the game's own
        float j = v > 0.f ? v : g_stock_jumpvel; uint32_t b = 0; if (j > 0.f) memcpy(&b, &j, 4);
        cmd->jumpvel_bits = b; persist_setting("jumpvel", val); persist_setting("fly", "0"); return 1; }
    // Air jumps: "unlimited" wins while it is on; otherwise the explicit count if one was given,
    // otherwise the game's own. The two can arrive in either order (saved settings are replayed
    // unordered at shell start), so both are remembered and the result is recomputed each time.
    static bool unlim = cmd->naj_p1 >= 10000u; static int explicitJumps = -1;
    if (!strcmp(name, "unlimjump") || !strcmp(name, "airjumps")) {
        if (name[0] == 'u') { unlim = v != 0.f; persist_setting("unlimjump", unlim ? "1" : "0"); }
        else explicitJumps = v < 0.f ? -1 : (int)v;
        cmd->naj_p1 = unlim ? 10000u : (uint32_t)(explicitJumps >= 0 ? explicitJumps : (int)g_stock_airjumps) + 1u;
        return 1; }
    if (!strcmp(name, "moonjump"))  { cmd->moon_on = v != 0.f ? 1u : 0u; persist_setting("moonjump", v != 0.f ? "1" : "0"); return 1; }
    if (!strcmp(name, "moonrise"))  { cmd->moon_rise = v; persist_setting("moonrise", val); return 1; }
    if (!strcmp(name, "nogravity")) { cmd->nogravity = v != 0.f ? 1u : 0u; __system_property_set("hsr.nogravity", v != 0.f ? "1" : "0"); return 1; }
    // No ranges are enforced here: the control panel is meant to accept whatever is typed. Only
    // values that cannot mean anything are refused (a negative angle, a non-positive far plane).
    if (!strcmp(name, "slopelimit")) { if (v < 0.f) return 0; cmd->slope_deg = v; persist_setting("slopelimit", val); return 1; }
    if (!strcmp(name, "farclip"))   { if (!(v > 0.f)) return 0; memcpy(&g_far_bits, &v, 4); persist_setting("farclip", val); return 1; }
    return 0;
}
extern "C" int aio_get_json(char* out, int cap) {
    CmdBlock* cmd = g_moon_cmd; if (!cmd) return snprintf(out, (size_t)cap, "{\"ready\":false}\n");
    float jv = 0.f, far = 0.f; uint32_t jb = cmd->jumpvel_bits; memcpy(&jv, &jb, 4); memcpy(&far, &g_far_bits, 4);
    uint32_t np = cmd->naj_p1;
    return snprintf(out, (size_t)cap,
        "{\"ready\":true,\"jumpvel\":%g,\"stock_jumpvel\":%g,\"unlimjump\":%d,\"airjumps\":%d,\"stock_airjumps\":%u,"
        "\"moonjump\":%u,\"moonrise\":%g,\"nogravity\":%u,\"slopelimit\":%g,\"farclip\":%g,\"cfg_ok\":%u,\"loco_tick\":%u}\n",
        (double)jv, (double)g_stock_jumpvel, np >= 10000u ? 1 : 0, np ? (int)np - 1 : -1, g_stock_airjumps,
        cmd->moon_on, (double)cmd->moon_rise, cmd->nogravity, (double)cmd->slope_deg, (double)far, cmd->cfg_ok, cmd->tick);
}

// ============================================================================
//  Worker — runs in com.oculus.vrshell after specialize.
// ============================================================================
static void* worker(void*) {
    LOGI("worker started — scanning embedded libshell for patch sites");

    bool wantJump = prop_on("unlimjump", true);       // FEATURE 2: ON by default
    bool wantFly  = prop_on("fly", false);
    float flyvel  = prop_f("flyvel", 8.0f, 0.1f, 200.0f);
    bool wantFar  = prop_on("farclip_on", true);      // FEATURE 1: ON by default
    float farVal  = prop_f("farclip", 150000.0f, 0.0f, 3.0e38f);   // no upper limit: the panel accepts any value
    bool wantCP   = prop_on("crashproof", true);      // FEATURE 5: ON by default

    // command block for player-ctl (independent mmap page — never module memory)
    size_t PG = (size_t)sysconf(_SC_PAGESIZE);
    CmdBlock* cmd = (CmdBlock*)mmap(nullptr, PG, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (cmd == MAP_FAILED) cmd = nullptr; else memset((void*)cmd, 0, sizeof *cmd);
    (void)moon_pulse_thread; (void)g_moon_cmd;   // superseded by apply_ccmove (real motion-point hook)
    if (cmd) { cmd->moon_on = prop_on("moonjump", true) ? 1u : 0u;             // MOONJUMP on by default
               cmd->moon_rise = prop_f("moonrise", 0.050f, -3.0e38f, 3.0e38f);       // per-frame vertical lift (user-tuned natural climb; hsr.moonrise to adjust)
               cmd->moon_hold = (uint32_t)prop_f("moonhold", 8.0f, 0.0f, 600.0f); // tap-window frames before fly kicks in
               // NO-GRAVITY always starts OFF (gravity ON) on every vrshell launch / env switch. The editor
               // "No gravity" toggle sets hsr.nogravity=1, a NON-persist system prop that SURVIVES vrshell
               // restarts (only a reboot clears it) — so once toggled, every env switch kept gravity OFF
               // ("switch env, no gravity on restart, should have gravity"). Force it off + CLEAR the sticky
               // prop at startup so no-gravity is a live per-session toggle, never a carried-over default.
               cmd->nogravity = 0u; __system_property_set("hsr.nogravity", "0");
               // Jump tuning (live via the control panel / bridge `set`): air jumps and jump strength.
               //   hsr.unlimjump 1  -> 9999 air jumps        hsr.jumpvel <m/s> -> jump strength (0 = game default)
               //   hsr.fly 1 (legacy) means "jump strength = hsr.flyvel" when hsr.jumpvel is not set.
               { float jv = prop_f("jumpvel", 0.0f, -1.0f, 3.0e38f);
                 if (jv <= 0.0f && wantFly) jv = flyvel;
                 uint32_t jb = 0; if (jv > 0.0f) memcpy(&jb, &jv, 4);
                 cmd->jumpvel_bits = jb; cmd->naj_p1 = wantJump ? 10000u : 0u; }
               g_moon_cmd = cmd; }                                              // expose to the ctl-server accessors (rendertrace TU)

    bool doneFar = !wantFar, doneLoco = false, doneCP = !wantCP || g_cp_done;   // g_cp_done if hooked synchronously in postAppSpecialize
    // MOONJUMP (apply_ccmove) + raw jump-button capture (apply_hpi) SELF-LOCATE via their own
    // byte-exact signatures (kMoveSig / kHpiSig) — they take the loco fn as a param but ignore it
    // (`(void)loco;`). They USED to be nested inside the find_loco() block, so when the LOCOMOTION
    // signature drifts on a new VrShell build (v207: kLocoSig no longer matches) find_loco() returns
    // null and moonjump/fly silently never armed — even though kMoveSig/kHpiSig were still present and
    // unique. Install them INDEPENDENTLY of the loco gate so hold-jump-to-fly survives loco-sig drift.
    bool doneMove = !cmd, doneHpi = !cmd;   // both drive off the cmd block; if mmap failed, don't arm
    for (int i = 0; i < 24000 && (!doneFar || !doneLoco || !doneCP || !doneMove || !doneHpi); ++i) {
        // FEATURE 5 first: the asset-init dispatch exists from process start; hook it
        // BEFORE the env's HSR:Async loads assets so the bad-mesh throw is caught.
        if (!doneCP)   { uint8_t* af = find_init_asset(); if (af) {
            if (*(volatile uint32_t*)af == 0x58000050u) LOGW("crashproof already hooked — skipping");
            else { capture_lib_range(); apply_crashproof(af); }
            doneCP = true; } }
        if (!doneFar)  { uint8_t* fn = find_far();  if (fn) { apply_farclip(fn, farVal);
            if (prop_on("nonav", true)) apply_nonav(fn);              // suppress the Navigator menu auto-open (hsr.nonav=0 to allow it)
            doneFar = true; } }
        // MOONJUMP / FLY / NO-GRAVITY — self-locating (kMoveSig), independent of the loco fn.
        if (!doneMove) { if (find_move()) { apply_ccmove(nullptr, cmd);
                                            cmd->slope_deg = prop_f("slopelimit", 89.0f, -1.0f, 3.0e38f);   // 0 = stock
                                            apply_slope(cmd); doneMove = true; } }
        // RAW jump-button capture for the hold-to-fly gate (kHpiSig) — self-locating, independent.
        if (!doneHpi)  { if (find_hpi())  { apply_hpi(nullptr, cmd);   doneHpi = true; } }
        if (!doneLoco) { uint8_t* lf = find_loco(); if (lf) {
            if (*(volatile uint32_t*)lf == 0x58000050u) LOGW("loco already hooked — skipping");
            else if (cmd)                             { apply_locomotion(lf, cmd, wantJump, wantFly, flyvel); }   // numAirJumps/fly (gated on cmd.cfg_ok, see apply_jump_cfg) + walk/teleport-delta/pos capture
            else                                        LOGW("loco: cmd mmap failed — skipping");
            doneLoco = true; } }
        if (doneFar && doneLoco && doneCP && doneMove && doneHpi) break;
        usleep(50 * 1000);
        if (i == 400) LOGI("waiting for VrShell render/locomotion code (env not up yet)…");
    }
    if (!doneFar)  LOGW("far-clip site not found in ~20min — left stock");
    if (!doneLoco) LOGW("locomotion site not found in ~20min — left stock");
    if (!doneCP)   LOGW("crashproof site not found in ~20min — left stock");
    if (!doneMove) LOGW("moonjump move() site not found — hold-to-fly unavailable");
    if (!doneHpi)  LOGW("HsrPlayerInput capture site not found — jump-button gate unavailable");

    // FEATURE 4 — debug-UI + verbose are BLIND WRITES to globals at struct offsets taken
    // from the V205.2 IDB. We PROVED this device build differs from that IDB (the ShellConfig
    // was NOT at +376), so those offsets may be wrong -> the writes corrupt shell UI state
    // (the profile-hover menu VANISHED). GATE them OFF by default until each write target is
    // re-verified against THIS build; `setprop hsr.debugui 1` / `hsr.verbose 1` to opt back in.
    // verbose is PATTERN-resolved (find_sig(kLogSig) -> resolve_adrp_global), not a blind fixed-offset
    // write, so it is safe on any build. ON by default now; hsr.verbose 0 to silence.
    if (prop_on("verbose", true)) apply_verbose(); else feat_report("verbose", false, "off (hsr.verbose 1 to enable)");
    // debug-UI dropped from the status list (its offsets are unverified on this build and the blind
    // writes can corrupt the shell UI); still opt-in via hsr.debugui for anyone who wants to try it.
    if (prop_on("debugui", false)) apply_debugui();

    // FEATURE 3 — resolve the teleport plumbing and serve player-ctl prop commands.
    // resolve_teleport also gives us &g_ShellApp, which force_unlock_menu() reuses.
    bool tpOk = resolve_teleport();          // 206: ShellApp message path (reports "teleport" itself)
    if (resolve_hls()) tpOk = true;          // every build: HomeLocomotionSystem::teleport (overrides the report)
    char buf[PROP_VALUE_MAX]; int li=0; float wtgt[3]={0,0,0}; bool wact=false;
    for (;;) {
        if (!cmd) { usleep(500*1000); continue; }   // no command block -> nothing to drive
        apply_jump_cfg(cmd, wantJump, wantFly, flyvel);
        if (tpOk) {
            buf[0]=0; if (__system_property_get("hsr.tp", buf)>0 && buf[0]) {
                float x,y,z,yaw=0.f;
                if (sscanf(buf,"%f %f %f %f",&x,&y,&z,&yaw)>=3) {
                    post_teleport(x,y,z,yaw); __system_property_set("hsr.tp","");
                    LOGI("teleport -> %.2f %.2f %.2f yaw %.2f", x,y,z,yaw);
                }
            }
            buf[0]=0; if (__system_property_get("hsr.rot", buf)>0 && buf[0]) {   // rotate = tp to curpos + yaw
                float yaw;
                if (cmd->tick!=0 && sscanf(buf,"%f",&yaw)==1) {
                    post_teleport(cmd->curpos[0],cmd->curpos[1],cmd->curpos[2],yaw);
                    __system_property_set("hsr.rot","");
                    LOGI("rotate -> yaw %.2f", yaw);
                }
            }
        }
        buf[0]=0; if (__system_property_get("hsr.walk", buf)>0) {
            if (!buf[0]) cmd->walk_on=0;
            else { float a,b; if (sscanf(buf,"%f %f",&a,&b)==2){ cmd->walk[0]=a; cmd->walk[1]=b; cmd->walk_on=(a||b)?1:0; } }
        }
        buf[0]=0; if (__system_property_get("hsr.moonrise", buf)>0 && buf[0]) { float r; if (sscanf(buf,"%f",&r)==1) cmd->moon_rise=r; }
        buf[0]=0; if (__system_property_get("hsr.moonhold", buf)>0 && buf[0]) { int h; if (sscanf(buf,"%d",&h)==1 && h>0) cmd->moon_hold=(uint32_t)h; }
        buf[0]=0; if (__system_property_get("hsr.moonjump", buf)>0 && buf[0]) cmd->moon_on = (buf[0]=='0')?0u:1u;
        buf[0]=0; if (__system_property_get("hsr.slopelimit", buf)>0 && buf[0]) { float d; if (sscanf(buf,"%f",&d)==1 && d>=0.f) cmd->slope_deg=d; }   // live: walkable slope limit (0 = stock)
        buf[0]=0; if (__system_property_get("hsr.nogravity", buf)>0 && buf[0]) cmd->nogravity = (buf[0]=='0')?0u:1u;   // MCP/UI no-gravity toggle
        // walk = accumulate a virtual target from the start pos + delta, teleport ~2.5 Hz (throttled)
        if (tpOk && cmd->walk_on && cmd->tick>0) {
            if (!wact){ wtgt[0]=cmd->curpos[0]; wtgt[1]=cmd->curpos[1]; wtgt[2]=cmd->curpos[2]; wact=true; }
            if ((li % 6)==0){ wtgt[0]+=cmd->walk[0]; wtgt[2]+=cmd->walk[1]; post_teleport(wtgt[0],wtgt[1],wtgt[2],0.f); }
        } else wact=false;
        // JUMP PROBE (RE only): floods logcat ~3x/sec and buries the one-shot feature-status
        // lines. Confirmed working -> OFF by default; `setprop hsr.jumpprobe 1` to re-enable.
        static int probe = prop_on("jumpprobe", false) ? 1 : 0;
        if (probe && cmd->a3_addr) {
            volatile uint8_t* a3 = (volatile uint8_t*)cmd->a3_addr;
            static uint8_t l97 = 255, l100 = 255;
            uint8_t b97 = a3[97], b100 = a3[100];
            if (b97 != l97 || b100 != l100) {
                float* md = (float*)(a3 + 176);
                uint32_t naj=0; float jiv=0, thr=0;
                if (cmd->cfg_addr) { volatile uint8_t* cf=(volatile uint8_t*)cmd->cfg_addr;
                    naj=*(volatile uint32_t*)(cf+44); jiv=*(volatile float*)(cf+32); thr=*(volatile float*)(cf+36); }
                LOGI("JUMPDBG btn97=%u jthis99=%u jumped100=%u | numAirJumps=%u jumpInitVel=%.2f thresh=%.2f",
                     a3[97],a3[99],a3[100], naj,jiv,thr);
                LOGI("PCDBG v3+84 accumulator.y (pre-add) = %.4f  [moon_on=%u moon_rise=%.3f]",
                     cmd->pc_y32, cmd->moon_on, cmd->moon_rise);
                l97 = b97; l100 = b100;
            }
            if ((li % 6) == 0 && cmd->hpi_addr) {   // dump HsrPlayerInput button "pressed" bytes to find JUMP
                uint8_t* h = (uint8_t*)cmd->hpi_addr;
                LOGI("HPIBTN 50=%u A0=%u C2=%u F2=%u 122=%u 152=%u 182=%u 1B2=%u 1E2=%u",
                     h[0x50],h[0xA0],h[0xC2],h[0xF2],h[0x122],h[0x152],h[0x182],h[0x1B2],h[0x1E2]);
            }
        }
        ++li; usleep(66*1000);
    }
    return nullptr;
}

// ============================================================================
//  Zygisk module entry — target com.oculus.vrshell, spawn the worker.
// ============================================================================
class QuestCtlAIO : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api* api, JNIEnv* env) override { api_ = api; env_ = env; }
    void preAppSpecialize(zygisk::AppSpecializeArgs* args) override {
        const char* nice = env_->GetStringUTFChars(args->nice_name, nullptr);
        target_ = nice && strncmp(nice, "com.oculus.vrshell", 18) == 0;  // prefix: inject EVERY vrshell + vrshell:child fork
        if (nice) env_->ReleaseStringUTFChars(args->nice_name, nice);
        if (!target_) api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }
    void postAppSpecialize(const zygisk::AppSpecializeArgs*) override {
        if (!target_) return;
        // FEATURE 5 SYNCHRONOUS: hook the asset-init dispatch HERE — before control
        // returns to the app and before the HSR:Async thread starts loading the env —
        // so the bad-mesh throw is already wrapped (a worker-thread race could miss the
        // first async load). The worker re-checks as a fallback (sees the existing hook).
        if (prop_on("crashproof", true)) install_crashproof_now();
        pthread_t t; pthread_create(&t, nullptr, worker, nullptr); pthread_detach(t);
    }
private:
    zygisk::Api* api_ = nullptr; JNIEnv* env_ = nullptr; bool target_ = false;
};

REGISTER_ZYGISK_MODULE(QuestCtlAIO)

// ============================================================================
//  DT_NEEDED COMPANION MODE — the patch is delivered as a .so that libshell
//  REQUIRES (added to libshell.so's DT_NEEDED via LIEF; both shipped in the
//  overlay-mounted VrShell.apk). The dynamic linker loads THIS .so when it
//  loads libshell — inside vrshell, before libshell's own constructors — and
//  this ctor spawns the same worker that scans /proc/self/maps for libshell and
//  installs every hook (far-clip / unlim-jump / loco / crashproof). No Zygisk
//  injection, no static cave: the dependency .so patches the runtime libshell.
//  Gated to the vrshell process so it's inert if ever dlopened anywhere else.
// ============================================================================
static bool aio_in_vrshell() {
    char buf[256] = {0};
    FILE* f = fopen("/proc/self/cmdline", "re");
    if (!f) return false;
    size_t n = fread(buf, 1, sizeof buf - 1, f); fclose(f); (void)n;
    return strstr(buf, "com.oculus.vrshell") != nullptr;
}
#ifndef AIO_MERGE_BUILD
// STANDALONE build: this TU owns its own constructor. In the ALL-IN-ONE merged
// build (-DAIO_MERGE_BUILD) the single core/orchestrator.cpp ctor drives every
// feature instead, so this ctor is compiled out and aio_worker_entry (below) is
// what the orchestrator calls — that's what guarantees moonjump arms alongside
// the dumper (two competing ctors used to drop one).
__attribute__((constructor))
static void aio_companion_ctor() {
    static bool started = false;
    if (started) return;
    started = true;
    if (!aio_in_vrshell()) return;   // only act inside the vrshell host process
    LOGI("DT_NEEDED companion ctor — libshell loaded us; spawning patch worker");
    pthread_t t; pthread_create(&t, nullptr, worker, nullptr); pthread_detach(t);
}
#else
// MERGED build: exported entry the orchestrator spawns. Runs the SAME crashproof
// pre-hook + worker the standalone ctor would, gated to the vrshell host process.
extern "C" void* aio_worker_entry(void*) {
    if (!aio_in_vrshell()) { LOGW("aio_worker_entry: not vrshell — skipping"); return nullptr; }
    LOGI("AIO worker entry (merged) — installing far-clip / moonjump / crashproof / debug-UI");
    if (prop_on("crashproof", true)) install_crashproof_now();   // hook asset-init before env async-loads
    return worker(nullptr);
}
#endif
