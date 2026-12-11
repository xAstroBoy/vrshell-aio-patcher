# vrshell-aio-patcher — all-in-one patched Quest VrShell

Companion device patcher for **[Quest-Home-Editor](https://github.com/xAstroBoy/Quest-Home-Editor)**. Every
Quest `VrShell` hook / tool is compiled into **one** `libquestctl_aio.so`, baked into libshell's existing
`DT_NEEDED` slot (libshell itself is left byte-for-byte untouched) and hot-swapped in via a Magisk overlay —
no reboot, no re-signing of libshell. It exposes a tiny TCP control server on `127.0.0.1:27042` (reachable
over `adb forward`) that the desktop editor and the MCP tools drive live.

> ⚠️ **This repo contains source only.** It patches Meta's proprietary `VrShell.apk` (which embeds
> `libshell.so`). **Neither the stock nor the patched APK is redistributed here** — you build your own from the
> `VrShell.apk` already on *your* headset (`scripts/build_and_deploy.sh` pulls it). Nothing in `.gitignore`'d
> `work/`, `dist/`, or the `*.apk` files leaves your machine.

## Delivery: Vector module (current)
The patcher now ships as a **Vector / LSPosed-API module** (`vector/`, package `com.xastroboy.vrshellaio`,
scope `com.oculus.vrshell`). The framework loads `Entry` into the shell's main process, which loads
`libvrshell_aio.so` straight out of the module apk; the native side waits for `libshell.so` to be mapped and
patches it **in memory**. The stock, platform-signed `VrShell.apk` is never repacked, re-signed or mounted, so
there is no signature-permission problem, no boot ordering to win and no Magisk module of our own.

```bash
vector/build.sh            # ndk-build + javac/d8 + aapt2 + zipalign + sign  ->  vector/VrShellAIO.apk
vector/build.sh install    # also: adb install, enable + scope it in Vector, restart the shell
```
A new build is live after `am force-stop com.oculus.vrshell` — no reboot. Turn it off with
`/data/adb/lspd/cli modules disable com.xastroboy.vrshellaio` (root shell) and restart the shell.
Status: `adb logcat -s AIO-Status AIO-Core QuestCtlAIO HSR-RT`, or the bridge command `stat`.

The older deliveries below (apk hot-swap, `build_zygisk/` Zygisk module) still build from the same feature
sources but are no longer the recommended path. Disable the `vrshell_zygisk` Magisk module when using the
Vector module — both would otherwise run in the same process until the next reboot.

### Install
1. Root (Magisk) and the [Vector](https://github.com/JingMatrix/Vector) framework on the headset.
2. Install `VrShellAIO.apk` from [Releases](../../releases), enable it in Vector for `com.oculus.vrshell` and
   `com.oculus.systemux`, then restart Quest Home (`am force-stop com.oculus.vrshell`) — or run
   `vector/build.sh install`, which does all of that.

### Control panel (no adb)
The module apk has a launcher entry, **VrShell AIO**, with three pages:
- **Movement** — jump strength, unlimited air jumps / exact count, hold-to-fly and its lift, no-gravity,
  walkable slope limit;
- **World** — far clip distance, world animation speed (freeze / slow / resume);
- **Status** — which hooks armed on this libshell build.

Every number is a plain numeric box with no imposed range. Changes apply immediately and are kept across
restarts. It uses no socket and no permission: settings are saved in the module's SharedPreferences (read inside
the shell through `XSharedPreferences`), commands travel as broadcasts to the module's code inside VrShell
(`Entry.CmdReceiver` → `nativeCmd`). The `127.0.0.1:27042` bridge stays for the desktop editor / MCP tools and
speaks the same commands, including `get` and `set <name> <value>`.

### SystemUX / dock fixes
The module is also scoped to `com.oculus.systemux` (SystemUX 210.0.0.115.904; class names are build-specific and
the fixes switch themselves off on any other build):
- **Menu that never shows again** — a SystemUX process that survives a shell restart keeps dead surfaces; it ends
  itself when a new shell process announces itself and is relaunched fresh.
- **Recent apps in the dock** — 2D apps (sideloaded panels such as Quest Games Optimizer) were never reported to
  the dock's three recent slots; the module reports the app you just opened to the dock's own view-model.
- **Open / close state** — the classic dock is re-subscribed to the shell's app-status service, so open apps are
  highlighted and its Close button closes them.
- **Apps that will not reopen** — after a shell restart an app's task can be left with no process; opening it from
  the dock then did nothing. A launch of an app whose process is not running now starts it in a fresh task.

OpenXR play-space tools (height, offsets, space drag / turn, fling…) and the root system panel are a separate
module: **[Quest Advanced Settings](https://github.com/xAstroBoy/quest-advanced-settings)**.

### libshell builds
Hook sites that can self-locate do so by signature (`scripts/reanchor.py <old.so> <new.so> --sigs` must show
exactly one hit each). The rest are per-build addresses in `src/common/builds.h`; the running build is
identified from the far-clip anchor and a site with offset `0` is reported as *not ported* instead of patched.

| feature | 206 | 210.0.0.307 |
|---|---|---|
| far-clip, moonjump / fly, no-gravity, input capture, locomotion (pos / `warp` / walk), crashproof, no-menu | ✓ | ✓ |
| unlimited jump / fly (per-frame config write, enabled after the live values are read back) | ✓ | ✓ |
| teleport with yaw (`hsr.tp`, `hsr.rot`, bridge `rot` / `warp … yaw`) | ✓ | ✓ via `HomeLocomotionSystem::teleport`, resolved by RTTI (the old `nativeTeleportToCoordinates` message is gone from 210) |
| world-time speed / freeze (`world <v>`), shader clock freeze / set | ✓ | ✓ |
| `world setphase` | ✓ | layer stride 0x168, phase +0x8C — derived from the code, not yet confirmed on a HzAnim env |
| dumper: cull / `renderables` / `envdump`, gtime | ✓ | ✓ |
| dumper: skeleton, hzanim | ✓ | hooked, same offsets; needs a skinned env to confirm |
| pin app to wall (`pinwall`) | ✓ | **not possible**: `HandlePinAppAtWall` no longer exists in libshell |
| verbose logs | global poke | sets the `debug.logLevel=Verbose` property (applies at next shell start) |
| debug-UI (`hsr.debugui 1`, opt-in) | — | `debugui.enabled` default flipped; untested |

Porting to a new build: `scripts/libmatch.py <old.so> <new.so> NAME=0xVADDR…` finds a known function in the
new binary (string references, vtable slot, caller position); `scripts/libq.py <so> dis|fn|xref|str|vt|regs|bytes`
answers the follow-up questions. Add a row to `builds.h`, keep the old rows.

## Features (all opt-in via `hsr.*` system props / the bridge)
| feature | what | control |
|---|---|---|
| **far-clip** | extend the 5000 m PortalStereoCamera far plane so distant/cooked geometry isn't clipped | `hsr.farclip` |
| **moonjump / fly** | hold Jump = rise (hooks `PhysxCharacterController::move` right after gravity, writes the vertical-velocity accumulator) | `hsr.moonjump` / `hsr.fly` |
| **no-gravity** | zero the vertical velocity every frame so the player never falls / resets after a teleport | `hsr.nogravity`, bridge `nogravity 0\|1` |
| **teleport / rotate / walk** | post the game's own teleport message (respects collision, sets facing yaw) | bridge `warp x y z [yaw]` / `rot yaw`, `hsr.tp`/`hsr.rot`/`hsr.walk` |
| **player readback** | live feet + head position + head-forward heading + no-gravity state | bridge `playerpos` |
| **crashproof** | try/catch around asset-init so one bad cooked mesh can't take down the shell | `hsr.crashproof` |
| **world-time** | freeze / slow / scrub the entire animation clock (desktop timeline mirror) | bridge `world <speed>` / `world setphase` / `world settime` |
| **dumper** | on-device renderable / cull / skeleton / material dump | bridge `renderables`, `envdump`, `meshmat`, … |

## Bridge protocol
Newline-delimited commands over a **persistent** TCP connection on `127.0.0.1:27042` (one connection can stream
many commands — the editor keeps it open for smooth live control; one-shot clients also work). Examples:
```
printf 'nogravity 1\nwarp 0 8 0\nplayerpos\n' | nc 127.0.0.1 27042
# -> OK nogravity ON ...
# -> OK warp -> 0.00,8.00,0.00 yaw 0.000
# -> head=.. face=<deg> feet=0.000,8.000,0.000 nograv=1 (aio)
```
`questctl` (a Magisk `system/bin` shim) wraps the same via props for the MCP: `questctl nogravity 1`,
`questctl teleport X Y Z [yaw]`, `questctl rotate YAW`, `questctl status`, …

## Layout
```
src/
  common/     hookutil.h (pattern-scan / ADRP-resolve / trampoline-install / arm64 encoders / feat_report),
              zygisk.hpp (the standard Zygisk module API header)
  features/   aio.cpp        far-clip / moonjump / fly / no-gravity / teleport / crashproof
              rendertrace.cpp on-device dumper + the 127.0.0.1:27042 control server
              player.cpp     walk / rotate / pos (standalone Zygisk variant)
              unlock.cpp     unlock built-in hidden menus
  common/     builds.h       per-build libshell addresses + build identification + fault-proof reads
  core/       orchestrator.cpp  the ONE start that spawns every feature worker (a single ctor avoids the
                                init-array GC that used to drop one feature in the merged build)
              vector_entry.cpp  JNI_OnLoad for the Vector module · zygisk_entry.cpp for the Zygisk module
  merge/      *_tu.cpp       thin wrappers so each feature TU links into the one .so
vector/       the Vector module: AndroidManifest.xml · src/…/Entry.java · jni/Android.mk · build.sh
build/        Android.mk  Application.mk        (ndk-build, DT_NEEDED flavour)
scripts/      reanchor.py · libmatch.py · libq.py  (port anchors to a new libshell build)
              build_aio.py (LIEF: add the DT_NEEDED) · replace_lib.py (swap the .so into the apk) · build_and_deploy.sh
module/       service.sh (launch-first bind + arm props) · post-fs-data.sh · system/bin/questctl
mcp/          quest_ctl_mcp.py · hsr_world_mcp.py   (Claude MCP: runtime inspect + control)
```

## Build + deploy
```bash
scripts/build_and_deploy.sh     # ndk-build the .so, swap it into YOUR VrShell.apk, sign, hot-swap, restart
```
Requires: Android NDK (`ndk-build`), Android build-tools (`zipalign` + `apksigner`), a **rooted** Quest with
Magisk, and `adb`. The deploy binds the patched apk over `/system_ext/priv-app/VrShell/VrShell.apk` inside PID 1's
mount namespace (`nsenter`) so it survives without a reboot; `module/service.sh` re-applies it at boot (launch-first
so PMS keeps the platform signature/permissions).

⚠️ Notes learned the hard way: use **PowerShell** for `adb push` on Windows (MSYS mangles `/sdcard`); patch the
`.so` inside the apk (never LIEF-rewrite the ~43 MB `libshell.so` a second time — it corrupts it); a re-signed
`VrShell.apk` loses the `signature|knownSigner` `READ_SETTINGS` permission, which is why the boot bind happens
*after* PMS has scanned the stock apk.

## Design
- **One `.so`, libshell untouched.** We only replace `libquestctl_aio.so` inside the apk; libshell's DT_NEEDED
  already points at it. This is why moonjump/far-clip never corrupt the shell.
- **One worker installs everything and reports per-feature** via `feat_report(name, ok, detail)` → the `stat`
  bridge command shows exactly which hook armed or failed, instead of guessing.
- **Opt-in + recoverable**: every feature is a prop, default-safe; a bad hook is recovered by flipping the prop
  and reloading the shell — no reboot, disk untouched.

Not affiliated with Meta. For research/personal use on hardware you own.
