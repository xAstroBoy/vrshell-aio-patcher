package com.xastroboy.vrshellaio;

/**
 * Names shared by the two halves of the module: Entry (inside com.oculus.vrshell) and Panel
 * (the module's own app process). Kept apart from Entry because Entry implements Xposed
 * interfaces that only exist in a hooked process.
 */
final class Ipc {
    private Ipc() {}

    static final String MODULE = "com.xastroboy.vrshellaio";
    static final String SHELL = "com.oculus.vrshell";
    /** SharedPreferences file the panel writes and the shell side reads via XSharedPreferences. */
    static final String PREFS = "settings";
    /** Panel -> shell: run one patcher command. Extras: LINE, ID. */
    static final String ACTION_CMD = MODULE + ".CMD";
    /** Shell -> panel: the reply. Extras: ID, REPLY. */
    static final String ACTION_REPLY = MODULE + ".REPLY";
    static final String EXTRA_LINE = "line";
    static final String EXTRA_ID = "id";
    static final String EXTRA_REPLY = "reply";
}
