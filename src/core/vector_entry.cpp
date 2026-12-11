// ============================================================================
//  core/vector_entry.cpp — native entry for the Vector (LSPosed-API) module.
//
//  Delivery: the module's Java class (vector/src/.../Entry.java) is loaded by the
//  Vector framework into every process in its scope. For com.oculus.vrshell's main
//  process it calls System.loadLibrary("vrshell_aio"), which lands here.
//
//  Nothing on disk is modified and nothing is mounted: VrShell.apk stays the stock,
//  platform-signed file, libshell.so is patched in memory after the linker maps it,
//  and each hook goes through the feature workers that the orchestrator starts.
//
//  Compared with the Zygisk entry (core/zygisk_entry.cpp): that one has to arm from
//  preAppSpecialize, cannot start a thread there, and inline-hooks android_dlopen_ext
//  to get a later foothold; it also needs its own Magisk module and a zygote restart
//  (reboot) to pick up a new build of the .so. Here the framework calls us on the
//  app's main thread during bindApplication, when the process is already the real app
//  and threads are allowed, and a new build is live after `am force-stop` of the shell.
// ============================================================================
#define LOG_TAG "AIO-Vector"
#include "hookutil.h"
#include <jni.h>

extern "C" bool aio_orchestrator_start(const char* how);

static jboolean native_start(JNIEnv*, jclass) {
    return aio_orchestrator_start("vector module") ? JNI_TRUE : JNI_FALSE;
}

// One bridge command in, its reply out — the same line protocol the 127.0.0.1:27042 server
// speaks (`get`, `set <name> <value>`, `stat`, `world …`), called in-process by Entry.java on
// behalf of the control-panel app.
extern "C" int rt_bridge_dispatch(const char* line, char* out, int cap);
static jstring native_cmd(JNIEnv* env, jclass, jstring jline) {
    if (!jline) return nullptr;
    const char* line = env->GetStringUTFChars(jline, nullptr);
    if (!line) return nullptr;
    static const int kCap = 65536;
    char* out = (char*)malloc(kCap);
    jstring res = nullptr;
    if (out) {
        int n = rt_bridge_dispatch(line, out, kCap);
        if (n < 0) n = 0; if (n >= kCap) n = kCap - 1;
        out[n] = 0;
        res = env->NewStringUTF(out);
        free(out);
    }
    env->ReleaseStringUTFChars(jline, line);
    return res;
}

// Construct an instance of `cls` by running its SUPERCLASS constructor (Context) on it.
// SystemUX's dex is optimised so that some subclasses have no constructor of their own — the
// app's bytecode does `new Sub` + `Super.<init>(ctx)` directly — which reflection cannot
// express (getDeclaredConstructors() is empty). JNI can: AllocObject + CallNonvirtual.
static jobject native_construct(JNIEnv* env, jclass, jclass cls, jobject ctx) {
    if (!cls || !ctx) return nullptr;
    jclass sup = env->GetSuperclass(cls);
    if (!sup) return nullptr;
    jmethodID init = env->GetMethodID(sup, "<init>", "(Landroid/content/Context;)V");
    if (!init) { env->ExceptionClear(); return nullptr; }
    jobject obj = env->AllocObject(cls);
    if (!obj) { env->ExceptionClear(); return nullptr; }
    env->CallNonvirtualVoidMethod(obj, sup, init, ctx);
    if (env->ExceptionCheck()) return nullptr;      // let the Java caller see the exception
    return obj;
}

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    JNIEnv* env = nullptr;
    if (vm->GetEnv((void**)&env, JNI_VERSION_1_6) != JNI_OK || !env) return JNI_ERR;
    // The Java side asks for the start explicitly so a failure is visible to it (and logged
    // through the framework) instead of being a silent constructor side effect.
    jclass cls = env->FindClass("com/xastroboy/vrshellaio/Entry");
    // This library is also loaded in com.oculus.systemux (for nativeConstruct only), so nothing
    // here may start the patcher on its own: Entry.nativeStart() is the only start, and Entry
    // calls it in VrShell alone.
    if (!cls) { env->ExceptionClear(); LOGE("Entry class not found — natives not registered"); return JNI_VERSION_1_6; }
    static const JNINativeMethod m[] = { { "nativeStart", "()Z", (void*)native_start },
                                         { "nativeCmd", "(Ljava/lang/String;)Ljava/lang/String;", (void*)native_cmd },
                                         { "nativeConstruct", "(Ljava/lang/Class;Ljava/lang/Object;)Ljava/lang/Object;", (void*)native_construct } };
    if (env->RegisterNatives(cls, m, 3) != JNI_OK) { env->ExceptionClear(); LOGE("RegisterNatives failed — natives unavailable"); }
    return JNI_VERSION_1_6;
}
