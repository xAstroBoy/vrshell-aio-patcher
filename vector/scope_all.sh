#!/system/bin/sh
# Enable the VrShell AIO module in Vector and scope it to the shell and SystemUX only.
# Run as root on the headset. (Games are the business of the separate Quest Advanced Settings
# module, not of this one.)
PKG=com.xastroboy.vrshellaio
CLI=/data/adb/lspd/cli
$CLI modules enable $PKG
$CLI scope set $PKG com.oculus.vrshell/0 com.oculus.systemux/0 | tail -1
