// ============================================================================
//  builds.h — per-build libshell anchors (standalone: no logging macros, so the
//  rendertrace TU can include it next to its own LOGI/LOGW).
//
//  Everything that CAN self-locate does so by signature (far-clip, locomotion,
//  moonjump, input capture, crashproof). What cannot is listed here per build as
//  an ELF virtual address plus the first 8 bytes expected at that address.
//
//  A build is identified from the far-clip function, which is always found by
//  signature: `fn - row.far` must be a page-aligned address holding the ELF magic.
//  That makes `base` the real load bias of libshell, and makes a row impossible to
//  apply to the wrong build. A site whose offset is 0 is "not ported to this
//  build": the feature that needs it reports FAILED and nothing is patched.
//
//  Adding a build: scripts/libmatch.py + scripts/libq.py locate each site in the
//  new libshell.so; add a row, keep the old ones.
// ============================================================================
#pragma once
#include <cstdint>
#include <cstring>
#include <unistd.h>
#include <sys/uio.h>

namespace lsb {

struct Site { uintptr_t off; uint8_t pro[8]; };

struct Build {
    const char* name;
    uintptr_t far;            // ViewCameraManager per-frame update (identity anchor)
    Site nav;                 // NavigatorController show/transition (no-menu)
    Site culljob;             // RenderableCullJob worker
    Site skel;                // SkeletonSystem vf7
    Site slideloco;           // SlideLocomotionController::update (dumper's own capture)
    Site hzanim;              // AnimationPlayback pose
    Site prepin;              // AllocentricLaunchController::PrePinDefaultApps
    Site pinwall;             // AllocentricLaunchController::HandlePinAppAtWall (called, not hooked)
    Site hzplayback;          // HzAnimPlayback::update (world-time)
    Site guni;                // GlobalDescriptorManager::bind
    Site gtime_store;         // globalUniforms.time store site (mid-function)
    uintptr_t g_shellapp;     // g_ShellApp global
    uintptr_t op_new;         // operator new PLT
    uintptr_t tmq_post;       // TypedMessageQueue post
    uintptr_t loglevel;       // global default log level byte (flag byte follows)
    int hz_layers_off;        // HzAnimPlayback layers vector (begin,end); 0 = `world setphase` unsupported
    int hz_layer_stride;      // sizeof(HzAnimLayer)
    int hz_phase_off;         // HzAnimLayer state-0 normalized phase (float)
    uintptr_t dbgui_enabled;  // DynamicConfig<bool> "debugui.enabled" object; 0 = not located
    int dbgui_value_off;      // offset of its bool value inside the object
};

// 206.x as pulled from the headset on 2026-08-04 (work/audit_device).
// 210.0.0.307.539 pulled 2026-11-25. Each 210 site was matched to its 206 counterpart with
// scripts/libmatch.py and the structure offsets its thunk reads were compared with
// `libq.py regs` (cull ctx / list / proxy, skeleton, AnimationPlayback and the globalUniforms
// block are laid out identically; HzAnimPlayback's layer vector moved and the layer grew).
// Not in 210 at all: AllocentricLaunchController::HandlePinAppAtWall (no such function or
// string any more) and the nativeTeleportToCoordinates message path — yaw teleport goes
// through HomeLocomotionSystem instead (features/aio.cpp, resolved by RTTI on every build).
inline const Build kBuilds[] = {
    { "206",
      0xE43A80,
      { 0x106032C, {0xff,0x03,0x06,0xd1, 0xfd,0x7b,0x15,0xa9} },
      { 0xEA13A0,  {0xff,0xc3,0x01,0xd1, 0xfd,0x7b,0x01,0xa9} },
      { 0x15A4300, {0xef,0x3b,0xb6,0x6d, 0xed,0x33,0x01,0x6d} },
      { 0xEDAC30,  {0xff,0xc3,0x03,0xd1, 0xeb,0x2b,0x07,0x6d} },
      { 0x219A95C, {0xff,0xc3,0x01,0xd1, 0xfd,0x7b,0x04,0xa9} },
      { 0x106548C, {0xfd,0x7b,0xba,0xa9, 0xfb,0x0b,0x00,0xf9} },
      { 0x1067584, {0xff,0x03,0x05,0xd1, 0xfd,0x7b,0x0e,0xa9} },
      { 0x1CF0450, {0xeb,0x2b,0xb8,0x6d, 0xe9,0x23,0x01,0x6d} },
      { 0x1830904, {0xef,0x3b,0xb6,0x6d, 0xed,0x33,0x01,0x6d} },
      { 0x1830A50, {0x80,0x57,0x02,0xbd, 0xe0,0x02,0x40,0xf9} },
      0x2A2A030, 0x286F4C0, 0xCC43E8, 0x2A9D5F4, 384, 320, 148,
      0, 0 },
    { "210",
      0xA14654,
      { 0xC72300,  {0xfd,0x7b,0xbd,0xa9, 0xf6,0x57,0x01,0xa9} },
      { 0x554A7C,  {0xff,0xc3,0x01,0xd1, 0xfd,0x7b,0x01,0xa9} },
      { 0x121BE24, {0xef,0x3b,0xb6,0x6d, 0xed,0x33,0x01,0x6d} },
      { 0, {0} },                                                  // loco: owned by the AIO hook
      { 0x1BC73B0, {0xff,0xc3,0x01,0xd1, 0xfd,0x7b,0x04,0xa9} },
      { 0xC75390,  {0xfd,0x7b,0xbb,0xa9, 0xfa,0x67,0x01,0xa9} },
      { 0, {0} },                                                  // HandlePinAppAtWall: removed by Meta
      { 0x953D88,  {0xeb,0x2b,0xb8,0x6d, 0xe9,0x23,0x01,0x6d} },
      { 0x98D16C,  {0xef,0x3b,0xb6,0x6d, 0xed,0x33,0x01,0x6d} },
      { 0x98DAF4,  {0xa0,0x56,0x02,0xbd, 0xc0,0x02,0x40,0xf9} },   // STR S0,[X21,#0x254]; LDR X0,[X22]
      0, 0, 0, 0, 0x1A8, 0x168, 0x8C,
      0x244AA10, 0x48 },
};

// Fault-proof read of our own memory: a bad address returns false instead of SIGSEGV.
inline bool safe_rd(uint64_t addr, void* out, size_t len) {
    struct iovec lo{ out, len }, ro{ (void*)addr, len };
    return process_vm_readv(getpid(), &lo, 1, &ro, 1, 0) == (ssize_t)len;
}

// Identify the running build from the far-clip function address. Returns the row and the
// libshell load bias, or nullptr when the build is not in the table.
inline const Build* identify(const uint8_t* far_fn, uint8_t** base_out) {
    for (const Build& b : kBuilds) {
        uintptr_t cand = (uintptr_t)far_fn - b.far;
        if (cand & 0xFFF) continue;
        uint8_t magic[4];
        if (!safe_rd(cand, magic, 4) || memcmp(magic, "\x7f" "ELF", 4) != 0) continue;
        if (base_out) *base_out = (uint8_t*)cand;
        return &b;
    }
    return nullptr;
}

// Resolve a site: nullptr when not ported or when the bytes there are not the expected
// prologue. `hooked_ok` also accepts our own jump stub (LDR X16,[PC,#8]) as "already hooked".
inline uint8_t* site(uint8_t* base, const Site& s, bool hooked_ok = false) {
    if (!base || !s.off) return nullptr;
    uint8_t got[8];
    if (!safe_rd((uint64_t)(base + s.off), got, 8)) return nullptr;
    if (memcmp(got, s.pro, 8) == 0) return base + s.off;
    if (hooked_ok && got[0] == 0x50 && got[1] == 0x00 && got[2] == 0x00 && got[3] == 0x58) return base + s.off;
    return nullptr;
}

} // namespace lsb
