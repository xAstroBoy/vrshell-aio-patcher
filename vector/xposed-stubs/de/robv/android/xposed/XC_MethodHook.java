// COMPILE-ONLY stub of the Xposed API (see IXposedHookLoadPackage.java).
package de.robv.android.xposed;

public abstract class XC_MethodHook {
    public XC_MethodHook() {}

    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {}
    protected void afterHookedMethod(MethodHookParam param) throws Throwable {}

    public static final class MethodHookParam {
        public Object[] args;
        public Object thisObject;
        public Object getResult() { return null; }
        public void setResult(Object result) {}
    }

    public abstract static class Unhook {
        public abstract void unhook();
    }
}
