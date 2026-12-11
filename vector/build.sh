#!/usr/bin/env bash
# Build the VrShell AIO Vector module (VrShellAIO.apk) offline with the Android SDK + NDK.
#
#   vector/build.sh            build
#   vector/build.sh install    build, install on the connected headset, enable the module for
#                              com.oculus.vrshell in the Vector framework and restart the shell
#
# Layout of the result: classes.dex (Entry only), assets/xposed_init,
# lib/arm64-v8a/libvrshell_aio.so stored uncompressed and 16 KiB-aligned.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

SDK="${ANDROID_SDK_ROOT:-C:/Android}"
NDK="${ANDROID_NDK_HOME:-$SDK/ndk/27.3.13750724}"
BT="$SDK/build-tools/37.0.0"
ANDROID_JAR="$SDK/platforms/android-34/android.jar"
PKG="com.xastroboy.vrshellaio"
OUT="$HERE/out"
APK="$HERE/VrShellAIO.apk"

rm -rf "$OUT"; mkdir -p "$OUT/classes" "$OUT/dex" "$OUT/stage/lib/arm64-v8a"

echo "== ndk-build =="
# ndk-build refuses a project path with spaces. On Windows hand it the 8.3 short form of the
# same directory; elsewhere there is nothing to convert to, so say so.
NHERE="$HERE"
case "$HERE" in
  *" "*) if command -v cygpath >/dev/null 2>&1; then NHERE="$(cygpath -ms "$HERE")"; fi
         case "$NHERE" in *" "*) echo "ERROR: ndk-build cannot build from a path with spaces: $HERE" >&2; exit 1;; esac;;
esac
"$NDK/ndk-build.cmd" -C "$NHERE" NDK_PROJECT_PATH="$NHERE" NDK_OUT="$NHERE/out/obj" NDK_LIBS_OUT="$NHERE/out/libs" -j8
cp "$OUT/libs/arm64-v8a/libvrshell_aio.so" "$OUT/stage/lib/arm64-v8a/"

echo "== javac =="
find src xposed-stubs -name '*.java' > "$OUT/sources.txt"
javac --release 11 -encoding UTF-8 -classpath "$ANDROID_JAR" -d "$OUT/classes" @"$OUT/sources.txt"

echo "== d8 (module classes only; the xposed stubs stay out of the dex) =="
CLASSES=$(cd "$OUT/classes" && find com -name '*.class')
( cd "$OUT/classes" && "$BT/d8.bat" --min-api 29 --output "$OUT/dex" $CLASSES --lib "$ANDROID_JAR" )

echo "== aapt2 compile + link (icon resources) =="
"$BT/aapt2.exe" compile --dir "$HERE/res" -o "$OUT/res.zip"
"$BT/aapt2.exe" link -I "$ANDROID_JAR" --manifest "$HERE/AndroidManifest.xml" -A "$HERE/assets" -R "$OUT/res.zip" \
  --min-sdk-version 29 --target-sdk-version 34 -o "$OUT/base.apk"

echo "== add dex + native lib (lib stored, not deflated) =="
cp "$OUT/dex/classes.dex" "$OUT/stage/classes.dex"
( cd "$OUT/stage" && jar uf ../base.apk classes.dex && jar u0f ../base.apk lib/arm64-v8a/libvrshell_aio.so )

echo "== zipalign (16 KiB pages for .so) + sign =="
KS="$HERE/../keystore/debug.keystore"
if [ ! -f "$KS" ]; then
  mkdir -p "$(dirname "$KS")"
  keytool -genkeypair -keystore "$KS" -storepass android -keypass android -alias androiddebugkey \
    -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=VrShell AIO" >/dev/null 2>&1
fi
"$BT/zipalign.exe" -f -P 16 4 "$OUT/base.apk" "$OUT/aligned.apk"
"$BT/apksigner.bat" sign --ks "$KS" --ks-pass pass:android --key-pass pass:android --out "$APK" "$OUT/aligned.apk"
echo "BUILT: $APK"

if [ "${1:-}" = "install" ]; then
  echo "== install + enable in Vector =="
  adb install -r "$APK"
  # MSYS would rewrite the leading-slash device paths below.
  export MSYS_NO_PATHCONV=1
  # Scope: the shell (patcher) and SystemUX (so a SystemUX left over from an old shell process
  # can be replaced, see Entry.UxWiring). Both are restarted so they pick up the new build.
  # The script is fed on stdin: with path conversion off, adb would not find a /d/... local path.
  adb shell "su -c 'cat > /data/local/tmp/vrshellaio_scope.sh'" < "$HERE/scope_all.sh"
  adb shell "su -c 'sh /data/local/tmp/vrshellaio_scope.sh; rm -f /data/local/tmp/vrshellaio_scope.sh'"
  adb shell "su -c 'am force-stop com.oculus.systemux; am force-stop com.oculus.vrshell'"
  echo "module enabled for com.oculus.vrshell + com.oculus.systemux; both restarted. Check: adb logcat -s AIO-Status AIO-Core QuestCtlAIO HSR-RT"
fi
