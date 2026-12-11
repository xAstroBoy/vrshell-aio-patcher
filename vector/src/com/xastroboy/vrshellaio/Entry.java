package com.xastroboy.vrshellaio;

import android.app.Activity;
import android.app.Application;
import android.app.usage.UsageEvents;
import android.app.usage.UsageStatsManager;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;

import java.util.Locale;
import java.util.Map;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.IXposedHookZygoteInit;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XSharedPreferences;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam;

/**
 * Vector / LSPosed entry for the VrShell all-in-one patcher. Runs INSIDE com.oculus.vrshell.
 *
 * 1. Loads libvrshell_aio.so from this apk; the native side waits for libshell.so to be mapped
 *    and patches it in memory.
 * 2. Is the control panel's other half, using what the framework provides instead of a socket:
 *      - settings: the panel writes its own SharedPreferences ("settings"); the framework makes
 *        that file readable here through XSharedPreferences, and they are applied on every
 *        shell start;
 *      - live commands and status: a broadcast pair (ACTION_CMD in, ACTION_REPLY out, addressed
 *        to the module package) whose handler calls straight into the native patcher.
 */
public final class Entry implements IXposedHookZygoteInit, IXposedHookLoadPackage {
    private static final String MODULE = Ipc.MODULE, PREFS = Ipc.PREFS;
    private static final String ACTION_CMD = Ipc.ACTION_CMD, ACTION_REPLY = Ipc.ACTION_REPLY;
    private static final String EXTRA_LINE = Ipc.EXTRA_LINE, EXTRA_ID = Ipc.EXTRA_ID, EXTRA_REPLY = Ipc.EXTRA_REPLY;

    private static final String TAG = "VrShellAIO: ";
    private static final String TARGET = Ipc.SHELL;
    private static final String LIB = "vrshell_aio";

    private static String modulePath;
    private static boolean loaded;

    /** Bound by JNI_OnLoad. */
    private static native boolean nativeStart();
    private static native String nativeCmd(String line);
    /** new cls via its superclass's (Context) constructor — see native_construct. */
    private static native Object nativeConstruct(Class<?> cls, Object context);

    @Override
    public void initZygote(StartupParam startupParam) {
        modulePath = startupParam.modulePath;
    }

    @Override
    public void handleLoadPackage(LoadPackageParam lpparam) {
        // Only the shell's own package in its main process: libshell lives there, and the
        // package also loads into helper processes that never map it.
        if (UX.equals(lpparam.packageName)) {            // SystemUX: only the stale-surface recovery, no native code
            synchronized (Entry.class) {
                if (loaded) return;
                loaded = true;
            }
            uxLoader = lpparam.classLoader;
            new Handler(Looper.getMainLooper()).post(new UxWiring());
            dockProbe(lpparam.classLoader);
            return;
        }
        if (!TARGET.equals(lpparam.packageName) || !TARGET.equals(lpparam.processName)) return;
        synchronized (Entry.class) {
            if (loaded) return;
            loaded = true;
        }
        try {
            load();
            reviveStaleLaunches();
            boolean ok = nativeStart();
            XposedBridge.log(TAG + (ok ? "native patcher started in " : "native patcher FAILED to start in ") + lpparam.processName);
            if (ok) new Handler(Looper.getMainLooper()).post(new Wiring());
        } catch (Throwable t) {
            XposedBridge.log(TAG + "could not load lib" + LIB + ".so in " + lpparam.packageName + ": " + t);
        }
    }

    /**
     * DEAD WINDOWS AFTER A SHELL RESTART. A 2D app's task outlives the shell process that owned
     * its window. If the app's own process has also gone, the task is left with an activity that
     * has no process (dumpsys: app=null). Opening the app from the dock then delivers the launch
     * to that empty task (single-task launch), Android brings it forward, no process is started
     * and nothing appears — "QGO does not open".
     *
     * Every activity start made by the shell goes through Instrumentation.execStartActivity. For
     * an app whose process is not running, FLAG_ACTIVITY_CLEAR_TASK is added: the empty task is
     * cleared and the activity created anew in a fresh process. A running app is left alone, so
     * switching to an open window keeps its state.
     */
    private static void reviveStaleLaunches() {
        try {
            XposedBridge.hookAllMethods(android.app.Instrumentation.class, "execStartActivity", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam p) {
                    try {
                        Intent in = null;
                        for (Object a : p.args) if (a instanceof Intent) { in = (Intent) a; break; }
                        if (in == null || in.getComponent() == null) return;
                        String pkg = in.getComponent().getPackageName();
                        if (TARGET.equals(pkg) || UX.equals(pkg) || pkg.startsWith("com.oculus.") || pkg.startsWith("com.meta.")) return;
                        Context ctx = currentApplication();
                        if (ctx == null || processRunning(ctx, pkg)) return;
                        in.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TASK | Intent.FLAG_ACTIVITY_NEW_TASK);
                        XposedBridge.log(TAG + "launch of " + pkg + ": its process is not running, starting it in a fresh task");
                    } catch (Throwable t) {
                        XposedBridge.log(TAG + "launch check: " + t);
                    }
                }
            });
        } catch (Throwable t) {
            XposedBridge.log(TAG + "launch revive unavailable: " + t);
        }
    }

    private static boolean processRunning(Context ctx, String pkg) {
        android.app.ActivityManager am = (android.app.ActivityManager) ctx.getSystemService(Context.ACTIVITY_SERVICE);
        java.util.List<android.app.ActivityManager.RunningAppProcessInfo> procs = am.getRunningAppProcesses();
        if (procs == null) return true;                       // cannot tell: change nothing
        for (android.app.ActivityManager.RunningAppProcessInfo pi : procs) {
            if (pkg.equals(pi.processName) || pi.processName.startsWith(pkg + ":")) return true;
            if (pi.pkgList != null) for (String s : pi.pkgList) if (pkg.equals(s)) return true;
        }
        return false;
    }

    /**
     * SystemUX (the universal menu / AnytimeUI, com.oculus.systemux) draws into panel layers that
     * VrShell owns. When the shell process dies and comes back — a crash, an update, a
     * force-stop — a SystemUX process that survived keeps its old surfaces, whose consumer no
     * longer exists: every frame fails with "dequeueBuffer failed … error -32" and the menu never
     * appears, while the new shell keeps re-launching AnytimeUIActivity every 30 s into that same
     * dead process. The stock system does not recover from this on its own.
     *
     * So a SystemUX process that predates the current shell process is ended once, and the
     * shell's next launch gets a fresh process with live surfaces. On a normal boot the shell
     * comes up first, nobody is listening yet and nothing happens.
     *
     * VrShell is not allowed to force-stop another package, so the two halves cooperate: the
     * shell side announces every new shell process (ACTION_SHELL_STARTED, addressed to SystemUX),
     * and the module — also loaded in SystemUX — answers by ending its own process. Any
     * SystemUX process that is alive to hear the announcement is by definition older than the
     * shell that sent it.
     */
    private static final String UX = "com.oculus.systemux";
    private static final String ACTION_SHELL_STARTED = MODULE + ".SHELL_STARTED";

    /** SystemUX side: wait for the Application, then listen for the shell's announcement. */
    private static final class UxWiring implements Runnable {
        private final Handler h = new Handler(Looper.getMainLooper());
        private int tries;

        @Override
        public void run() {
            try {
                Application app = currentApplication();
                if (app != null) {
                    register(app, new BroadcastReceiver() {
                        @Override
                        public void onReceive(Context c, Intent i) {
                            XposedBridge.log(TAG + "VrShell restarted under this SystemUX process (stale surfaces) — exiting so it is relaunched fresh");
                            android.os.Process.killProcess(android.os.Process.myPid());
                        }
                    }, ACTION_SHELL_STARTED);
                    wireAppStatus(app);
                    return;
                }
            } catch (Throwable t) {
                XposedBridge.log(TAG + "systemux wiring: " + t);
            }
            if (++tries < 240) h.postDelayed(this, 500);
        }
    }

    /**
     * DOCK RECENTS for 2D apps (SystemUX 210.0.0.115.904).
     *
     * The three "recent" slots of the dock belong to DynamicAppsViewModel (X.1iy). It adds an app
     * in two ways: onForegroundedPackageUpdate(pkg) (AI2) when an immersive app takes the
     * foreground, and onAppPanelDataUpdate(map) (AHE) for open 2D windows. Observed on this
     * build: AHE is delivered once at start-up with an EMPTY map and never again, so a 2D app —
     * Quest Games Optimizer, any sideloaded panel app — never reaches the dock, while the shell
     * stays "the foreground package" the whole time.
     *
     * Fix: do the reporting the second feed should have done. SystemUX holds
     * PACKAGE_USAGE_STATS, so the public UsageStatsManager tells us which app's activity was
     * just resumed; that package is handed to the view-model's own AI2. Everything downstream is
     * Meta's code: the exclusion list (system panels, the shell itself), pinned apps, the
     * unknown-sources icon/label lookup, the 3-slot limit, and saving aui_bar_apps_history.
     *
     * The class and method names are obfuscated and specific to this SystemUX build; on any
     * other build the lookup fails, this logs once and does nothing.
     */
    private static volatile Object dockVm;                       // X.1iy instance, captured from its own AI2 call
    private static final ThreadLocal<Boolean> feeding = new ThreadLocal<>();

    private static void dockProbe(ClassLoader cl) {
        try {
            Class<?> vm = Class.forName("X.1iy", false, cl);
            final java.lang.reflect.Method ai2 = vm.getMethod("AI2", String.class);
            XposedBridge.hookAllMethods(vm, "AI2", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam p) {
                    if (dockVm != p.thisObject) {
                        dockVm = p.thisObject;
                        XposedBridge.log(TAG + "dock view-model captured");
                    }
                }
            });
            final Handler main = new Handler(Looper.getMainLooper());
            main.postDelayed(new Runnable() {
                private long since = System.currentTimeMillis();
                private String last;
                private UsageStatsManager usm;

                @Override
                public void run() {
                    try {
                        if (usm == null) {
                            Application app = currentApplication();
                            if (app != null) usm = (UsageStatsManager) app.getSystemService(Context.USAGE_STATS_SERVICE);
                        }
                        // The dock activity usually exists before the lifecycle callbacks are registered
                        // (and is not re-created afterwards), so also look it up directly until the
                        // app-status subscription is in place.
                        if (statusManager == null) {
                            Activity dock = findActivity("com.oculus.panelapp.anytimeui.AnytimeUIActivity");
                            if (dock != null) connectAppStatus(dock);
                        }
                        Object target = dockVm;
                        if (usm != null && target != null) {
                            long now = System.currentTimeMillis();
                            UsageEvents ev = usm.queryEvents(since, now);
                            since = now;
                            UsageEvents.Event e = new UsageEvents.Event();
                            String resumed = null;
                            while (ev != null && ev.getNextEvent(e)) {
                                if (e.getEventType() == UsageEvents.Event.ACTIVITY_RESUMED) resumed = e.getPackageName();
                            }
                            if (resumed != null && !resumed.equals(last) && !TARGET.equals(resumed) && !UX.equals(resumed)) {
                                last = resumed;
                                ai2.invoke(target, resumed);
                                XposedBridge.log(TAG + "dock: reported " + resumed + " as opened");
                            }
                        }
                    } catch (Throwable t) {
                        XposedBridge.log(TAG + "dock feeder: " + t);
                    }
                    main.postDelayed(this, 1500);
                }
            }, 3000);
            XposedBridge.log(TAG + "dock recents feeder armed");
        } catch (Throwable t) {
            XposedBridge.log(TAG + "dock recents feeder unavailable on this SystemUX build: " + t);
        }
    }

    // ---------------------------------------------------------------------------------------
    //  DOCK RE-WIRE: open-window state for the classic dock (SystemUX 210.0.0.115.904)
    //
    //  The shell still publishes "which apps have which windows in which state" through its
    //  private IAppStatusIPCService, but in this SystemUX only ActiveTaskBarActivity subscribes;
    //  the converter that used to turn it into the dock's AppPanelData map (X.1ck) has no caller
    //  left. So the classic dock cannot mark a 2D app as open, nor act on its windows.
    //
    //  This subscribes the dock's own activity to that service with Meta's own IPC manager
    //  (X.1mF, exactly as ActiveTaskBarActivity does), rebuilds the AppPanelData map from each
    //  update — real volumetric window tokens and presence flags — and hands it to the dock's
    //  RunningAppManager (X.1co) and its listeners.
    // ---------------------------------------------------------------------------------------
    private static final String APP_STATUS_CB = "com.oculus.vrshell.privateipc.IAppStatusCallback";
    private static volatile Object statusCallback;      // our StandaloneAppStatusCallback instance
    private static Object statusManager;                // X.1mF, kept alive
    private static ClassLoader uxLoader;

    private static void wireAppStatus(Application app) {
        app.registerActivityLifecycleCallbacks(new Application.ActivityLifecycleCallbacks() {
            @Override public void onActivityResumed(Activity a) { connectAppStatus(a); }
            @Override public void onActivityCreated(Activity a, android.os.Bundle b) { }
            @Override public void onActivityStarted(Activity a) { connectAppStatus(a); }
            @Override public void onActivityPaused(Activity a) { }
            @Override public void onActivityStopped(Activity a) { }
            @Override public void onActivitySaveInstanceState(Activity a, android.os.Bundle b) { }
            @Override public void onActivityDestroyed(Activity a) { }
        });
    }

    private static synchronized void connectAppStatus(Activity a) {
        if (statusManager != null || !"com.oculus.panelapp.anytimeui.AnytimeUIActivity".equals(a.getClass().getName())) return;
        try {
            ClassLoader cl = uxLoader;
            Class<?> cbC = Class.forName("com.oculus.vrshell.privateipc.StandaloneAppStatusCallback", false, cl);
            final Object cb = cbC.getDeclaredConstructor().newInstance();
            XposedBridge.hookAllMethods(cbC, "onTransact", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam p) {
                    if (p.thisObject != statusCallback || ((Integer) p.args[0]) != 1) return;
                    android.os.Parcel in = (android.os.Parcel) p.args[1];
                    in.enforceInterface(APP_STATUS_CB);
                    final String json = in.readString();
                    p.setResult(Boolean.TRUE);
                    new Handler(Looper.getMainLooper()).post(new Runnable() {
                        @Override public void run() { onAppStatus(json); }
                    });
                }
            });
            statusCallback = cb;
            Class<?> mgrC = Class.forName("X.1mF", false, cl);
            Object mgr = null;
            for (java.lang.reflect.Constructor<?> k : mgrC.getDeclaredConstructors()) {
                if (k.getParameterTypes().length == 1 && k.getParameterTypes()[0].isAssignableFrom(a.getClass())) {
                    k.setAccessible(true); mgr = k.newInstance(a); break;
                }
            }
            if (mgr == null) {
                // No constructor of its own in the optimised dex: the app constructs it through the
                // superclass constructor. Do the same through JNI.
                load();
                mgr = nativeConstruct(mgrC, a);
            }
            if (mgr == null) throw new IllegalStateException("could not construct X.1mF");
            mgrC.getField("A00").set(mgr, cb);
            mgrC.getMethod("A07").invoke(mgr);                                   // bind to the shell service
            java.lang.reflect.Constructor<?> rk = Class.forName("X.1m0", false, cl).getDeclaredConstructors()[0];
            rk.setAccessible(true);
            Object register = rk.newInstance(mgr);
            for (java.lang.reflect.Method m : mgrC.getMethods()) {              // A09(lambda): run once connected
                if (m.getName().equals("A09") && m.getParameterTypes().length == 1) { m.invoke(mgr, register); break; }
            }
            statusManager = mgr;
            XposedBridge.log(TAG + "dock: subscribed to the shell's app-status service");
        } catch (Throwable t) {
            statusManager = Boolean.FALSE;                                       // do not retry on every resume
            XposedBridge.log(TAG + "dock: app-status subscription unavailable on this SystemUX build: " + t);
        }
    }

    /** A live activity of this process by class name, from ActivityThread's own record table. */
    private static Activity findActivity(String className) throws Exception {
        Class<?> at = Class.forName("android.app.ActivityThread");
        Object thread = at.getMethod("currentActivityThread").invoke(null);
        java.lang.reflect.Field f = at.getDeclaredField("mActivities");
        f.setAccessible(true);
        Map<?, ?> records = (Map<?, ?>) f.get(thread);
        for (Object r : records.values()) {
            java.lang.reflect.Field af = r.getClass().getDeclaredField("activity");
            af.setAccessible(true);
            Activity a = (Activity) af.get(r);
            if (a != null && className.equals(a.getClass().getName()) && !a.isDestroyed()) return a;
        }
        return null;
    }

    /** A blank instance without running a constructor (the class has none left to call). */
    private static Object allocate(Class<?> c) throws Exception {
        Class<?> u = Class.forName("sun.misc.Unsafe");
        java.lang.reflect.Field f = u.getDeclaredField("theUnsafe");
        f.setAccessible(true);
        return u.getMethod("allocateInstance", Class.class).invoke(f.get(null), c);
    }

    private static boolean statusDelivered;

    /**
     * One update from the shell, on the main thread:
     *   {"appState":[{"name":"pkg/Activity","panels":[{"panelId":2,"state":"Focused",
     *                 "volumetricWindowToken":"…","uri":"…"}]}],"mostRecent":["pkg/Activity"]}
     * becomes the dock's Map&lt;package, AppPanelData&gt; the way Meta's own (now uncalled) converter
     * X.1ck built it: the window tokens, token -> presence, and one flag per presence, with
     * FOCUSED also counting as foreground.
     */
    @SuppressWarnings({"unchecked", "rawtypes"})
    private static void onAppStatus(String json) {
        try {
            Object vm = dockVm;
            if (vm == null || json == null) return;
            ClassLoader cl = uxLoader;
            Class<?> dataC = Class.forName("com.oculus.panelapp.anytimeui.bar.apps.models.AppPanelData", false, cl);
            Class presC = Class.forName("com.oculus.vrshell.privateipc.appstatus.PanelPresence", false, cl);
            java.util.LinkedHashMap<String, Object> map = new java.util.LinkedHashMap<>();
            org.json.JSONArray apps = new org.json.JSONObject(json).optJSONArray("appState");
            for (int i = 0; apps != null && i < apps.length(); i++) {
                org.json.JSONObject app = apps.getJSONObject(i);
                String comp = app.optString("name", "");
                int slash = comp.indexOf('/');
                String pkg = slash > 0 ? comp.substring(0, slash) : comp;
                if (pkg.isEmpty()) continue;
                Object d = map.get(pkg);
                if (d == null) {
                    d = allocate(dataC);          // its constructors were optimised away; every field is set below
                    dataC.getField("A02").set(d, new java.util.ArrayList<String>());
                    dataC.getField("A03").set(d, new java.util.HashMap<String, Object>());
                    dataC.getField("A00").set(d, comp);
                    dataC.getField("A01").set(d, "");
                    map.put(pkg, d);
                }
                java.util.List<String> tokens = (java.util.List<String>) dataC.getField("A02").get(d);
                Map<String, Object> presence = (Map<String, Object>) dataC.getField("A03").get(d);
                org.json.JSONArray panels = app.optJSONArray("panels");
                for (int j = 0; panels != null && j < panels.length(); j++) {
                    org.json.JSONObject p = panels.getJSONObject(j);
                    String st = p.optString("state", "").toUpperCase(Locale.US);
                    String flag = st.equals("FOCUSED") ? "A05" : st.equals("FOREGROUND") ? "A06" : st.equals("BACKGROUND") ? "A04"
                                : st.equals("IMMERSIVE") ? "A07" : st.equals("THEATERSCREEN") ? "A08" : null;
                    if (flag == null) continue;
                    dataC.getField(flag).setBoolean(d, true);
                    if (flag.equals("A05")) dataC.getField("A06").setBoolean(d, true);
                    String uri = p.optString("uri", "");
                    if (!uri.isEmpty()) dataC.getField("A01").set(d, uri);
                    String token = p.optString("volumetricWindowToken", "");
                    if (!token.isEmpty()) { tokens.add(token); presence.put(token, Enum.valueOf(presC, st)); }
                }
            }
            // ImmutableMap: the builder's method names are obfuscated, so they are picked by shape.
            Class<?> bC = Class.forName("com.google.common.collect.ImmutableMap$Builder", false, cl);
            Object b = bC.getDeclaredConstructor().newInstance();
            Object immutable = null;
            for (java.lang.reflect.Method m : bC.getDeclaredMethods()) {
                Class<?>[] pt = m.getParameterTypes();
                if (!java.lang.reflect.Modifier.isStatic(m.getModifiers()) && pt.length == 1 && pt[0] == Iterable.class) {
                    m.setAccessible(true); m.invoke(b, map.entrySet()); break;
                }
            }
            for (java.lang.reflect.Method m : bC.getDeclaredMethods()) {
                Class<?>[] pt = m.getParameterTypes();
                if (java.lang.reflect.Modifier.isStatic(m.getModifiers()) && pt.length == 1 && pt[0] == bC) {
                    m.setAccessible(true); immutable = m.invoke(null, b); break;
                }
            }
            if (immutable == null) throw new IllegalStateException("ImmutableMap.Builder shape not recognised");
            // RunningAppManager = the view-model's X.1co field; give it the map and tell its listeners.
            Object rm = null;
            for (java.lang.reflect.Field f : vm.getClass().getDeclaredFields()) {
                if (f.getType().getName().equals("X.1co")) { f.setAccessible(true); rm = f.get(vm); break; }
            }
            if (rm == null) throw new IllegalStateException("RunningAppManager field not found");
            rm.getClass().getField("A00").set(rm, immutable);
            java.util.Collection<?> listeners = (java.util.Collection<?>) rm.getClass().getField("A0F").get(rm);
            for (Object l : new java.util.ArrayList<Object>(listeners)) {
                for (java.lang.reflect.Method m : l.getClass().getMethods()) {
                    if (m.getName().equals("AHE") && m.getParameterTypes().length == 1) { m.invoke(l, immutable); break; }
                }
            }
            if (!statusDelivered) {
                statusDelivered = true;
                XposedBridge.log(TAG + "dock: open-window state delivered (" + map.keySet() + ")");
            }
        } catch (Throwable t) {
            XposedBridge.log(TAG + "dock app-status: " + t + (t.getCause() != null ? " / " + t.getCause() : ""));
        }
    }

    private static void register(Context ctx, BroadcastReceiver r, String action) {
        IntentFilter f = new IntentFilter(action);
        if (Build.VERSION.SDK_INT >= 33) ctx.registerReceiver(r, f, Context.RECEIVER_EXPORTED);
        else ctx.registerReceiver(r, f);
    }

    /**
     * The module class loader normally has this apk's lib dir on its native search path, so
     * loadLibrary is enough. If a framework build does not set that path, fall back to the
     * linker's "apk!/entry" form, which needs the .so stored uncompressed and page-aligned
     * (build.sh does both).
     */
    private static void load() {
        try {
            System.loadLibrary(LIB);
        } catch (UnsatisfiedLinkError first) {
            if (modulePath == null) throw first;
            System.load(modulePath + "!/lib/arm64-v8a/lib" + LIB + ".so");
        }
    }

    /**
     * Runs on the shell's main looper until both halves are up: the Application object (needed
     * to register the receiver; it does not exist yet at handleLoadPackage time) and the native
     * patcher (its settings are only accepted once it has found libshell).
     */
    private static final class Wiring implements Runnable {
        private final Handler h = new Handler(Looper.getMainLooper());
        private boolean receiverUp, settingsApplied;
        private int tries;

        @Override
        public void run() {
            try {
                if (!receiverUp) {
                    Application app = currentApplication();
                    if (app != null) {
                        register(app, new CmdReceiver(), ACTION_CMD);
                        receiverUp = true;
                        // A SystemUX process that hears this predates us: see UxWiring.
                        app.sendBroadcast(new Intent(ACTION_SHELL_STARTED).setPackage(UX));
                    }
                }
                if (!settingsApplied) settingsApplied = applySavedSettings();
            } catch (Throwable t) {
                XposedBridge.log(TAG + "wiring: " + t);
            }
            if ((!receiverUp || !settingsApplied) && ++tries < 240) h.postDelayed(this, 500);
        }
    }

    private static Application currentApplication() throws Exception {
        return (Application) Class.forName("android.app.ActivityThread").getMethod("currentApplication").invoke(null);
    }

    /** Push every saved panel setting into the patcher. False while the patcher is not ready yet. */
    private static boolean applySavedSettings() {
        String st = nativeCmd("get");
        if (st == null || !st.contains("\"ready\":true")) return false;
        XSharedPreferences prefs = new XSharedPreferences(MODULE, PREFS);
        prefs.reload();
        Map<String, ?> all = prefs.getAll();
        int n = 0;
        if (all != null) {
            for (Map.Entry<String, ?> e : all.entrySet()) {
                if (!(e.getValue() instanceof Number)) continue;
                String k = e.getKey();
                float v = ((Number) e.getValue()).floatValue();
                if (k.indexOf('.') >= 0) continue;                       // not a patcher setting (keys left by older builds)
                nativeCmd(String.format(Locale.US, "set %s %s", k, Float.toString(v)));
                n++;
            }
        }
        XposedBridge.log(TAG + "applied " + n + " saved panel setting(s)");
        return true;
    }

    /** ACTION_CMD {line, id} -> run it in the patcher -> ACTION_REPLY {id, reply} to the module app. */
    private static final class CmdReceiver extends BroadcastReceiver {
        @Override
        public void onReceive(Context ctx, Intent in) {
            String line = in.getStringExtra(EXTRA_LINE);
            if (line == null || line.length() > 512) return;
            String reply;
            try {
                if (line.startsWith("launch ")) {        // open an app the way the dock does (from the shell process)
                    Intent li = ctx.getPackageManager().getLaunchIntentForPackage(line.substring(7).trim());
                    if (li == null) reply = "ERR no launcher activity";
                    else { li.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK); ctx.startActivity(li); reply = "OK launched " + li.getComponent(); }
                } else
                reply = nativeCmd(line);
            } catch (Throwable t) {
                reply = "ERR " + t;
            }
            Intent out = new Intent(ACTION_REPLY).setPackage(MODULE)
                    .putExtra(EXTRA_ID, in.getIntExtra(EXTRA_ID, 0))
                    .putExtra(EXTRA_REPLY, reply);
            ctx.sendBroadcast(out);
        }
    }
}
