// COMPILE-ONLY stub of the Xposed API. The real class is provided at runtime by the
// framework; build.sh keeps this package out of the dex.
package de.robv.android.xposed;

import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam;

public interface IXposedHookLoadPackage {
    void handleLoadPackage(LoadPackageParam lpparam) throws Throwable;
}
