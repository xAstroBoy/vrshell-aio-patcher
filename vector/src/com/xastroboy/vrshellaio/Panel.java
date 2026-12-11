package com.xastroboy.vrshellaio;

import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.widget.LinearLayout;
import android.widget.Switch;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;

/**
 * In-headset control panel for the VrShell patcher — the home environment only.
 *
 * The patcher runs inside com.oculus.vrshell, where the module's Entry class is loaded by the
 * Vector framework. This screen talks to that half of the module and to nothing else:
 *   - a change is saved in the module's SharedPreferences (which the framework exposes to the
 *     hooked process, so it is re-applied on every shell start) and sent as a command;
 *   - commands (`get`, `set <name> <value>`, `stat`, `world …`) travel as a broadcast to
 *     Entry.CmdReceiver and the reply comes back as a broadcast to this package.
 * No socket, no network permission, no adb, no root.
 */
public final class Panel extends Activity {
    private final Handler main = new Handler(Looper.getMainLooper());
    private final HashMap<Integer, Reply> pending = new HashMap<>();
    private int nextId;
    private final List<Runnable> refreshers = new ArrayList<>();
    private JSONObject state = new JSONObject();
    private Ui ui;
    private TextView hooks;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        ui = new Ui(this, "VrShell AIO");
        ui.status.setText("Connecting…");

        LinearLayout move = ui.page("Movement");
        ui.group(move, "Jump");
        number(move, "Jump strength", "m/s · 0 = game default", "jumpvel", "stock_jumpvel");
        toggle(move, "Unlimited air jumps", null, "unlimjump");
        number(move, "Air jumps", "exact count, used when unlimited is off", "airjumps", "stock_airjumps");
        ui.group(move, "Fly");
        toggle(move, "Hold jump to fly", null, "moonjump");
        number(move, "Fly lift per frame", "default 0.05", "moonrise", null);
        toggle(move, "No gravity", "hold your height", "nogravity");
        ui.group(move, "Surfaces");
        number(move, "Walkable slope limit", "degrees · 0 = game default", "slopelimit", null);

        LinearLayout world = ui.page("World");
        number(world, "Far clip distance", "metres · game default 5000", "farclip", null);
        Ui.Num speed = ui.number(world, "Animation speed", "× · 1 = normal, 0 = frozen",
                v -> send("world " + Float.toString(v), this::say));
        speed.box.setText("1");
        ui.extra(speed, "Resume").setOnClickListener(v -> send("world off", this::say));

        LinearLayout st = ui.page("Status");
        hooks = ui.mono(st);
        ui.action(st, "Reload", "read the current values back from the patcher", "Refresh").setOnClickListener(v -> reload());
    }

    @Override
    protected void onResume() {
        super.onResume();
        IntentFilter f = new IntentFilter(Ipc.ACTION_REPLY);
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(replies, f, Context.RECEIVER_EXPORTED);
        else registerReceiver(replies, f);
        reload();
    }

    @Override
    protected void onPause() {
        unregisterReceiver(replies);
        pending.clear();
        super.onPause();
    }

    // ---- controls -------------------------------------------------------------------------

    private void toggle(LinearLayout page, String label, String note, String name) {
        Switch s = ui.toggle(page, label, note, on -> set(name, on ? 1f : 0f));
        refreshers.add(() -> Ui.setQuiet(s, state.optInt(name, 0) != 0));
    }

    /** stockKey names a state field with the game's own value, shown in the note. */
    private void number(LinearLayout page, String label, String note, String name, String stockKey) {
        Ui.Num n = ui.number(page, label, note, v -> set(name, v));
        refreshers.add(() -> {
            if (!n.box.hasFocus() && state.has(name)) n.box.setText(Ui.fmt(state.optDouble(name, 0)));
            if (stockKey != null && state.has(stockKey))
                n.note.setText(note + " · game's own value " + Ui.fmt(state.optDouble(stockKey, 0)));
        });
    }

    private void say(String line) { ui.status.setText(line == null ? "Patcher not reachable" : line.trim()); }

    // ---- bridge ---------------------------------------------------------------------------

    private interface Reply { void got(String line); }

    /** Save the setting (the shell side re-applies saved settings on every start) and apply it now. */
    private void set(String name, float v) {
        send(String.format(Locale.US, "set %s %s", name, Float.toString(v)), line -> {
            if (line == null || !line.startsWith("OK")) { say(line); return; }      // refused: do not save it
            prefs().edit().putFloat(name, v).apply();
            reload();
        });
    }

    private void reload() {
        send("get", line -> {
            if (line == null) { ui.status.setText("Patcher not reachable — is the module enabled and the shell running?"); return; }
            try {
                state = new JSONObject(line);
                if (!state.optBoolean("ready", false)) { ui.status.setText("Patcher is starting…"); return; }
                ui.status.setText(state.optInt("loco_tick", 0) > 0 ? "Connected"
                        : "Connected · jump settings apply once you stand in a home environment");
                for (Runnable r : refreshers) r.run();
            } catch (Exception e) {
                ui.status.setText("Unexpected reply: " + line.trim());
            }
        });
        send("stat", line -> {
            if (line == null) { hooks.setText("—"); return; }
            try {
                JSONArray f = new JSONObject(line).getJSONArray("features");
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < f.length(); i++) {
                    JSONObject o = f.getJSONObject(i);
                    sb.append(o.optBoolean("armed") ? "✓ " : "✗ ").append(o.optString("name"));
                    if (!o.optBoolean("armed")) sb.append(" — ").append(o.optString("detail"));
                    if (i + 1 < f.length()) sb.append('\n');
                }
                hooks.setText(sb.toString());
            } catch (Exception e) {
                hooks.setText(line);
            }
        });
    }

    /**
     * The module's settings file. MODE_WORLD_READABLE is what tells the framework to keep it
     * where the hooked process can read it (XSharedPreferences); the framework intercepts the
     * mode for active modules. If the module is not active that mode is refused, and a private
     * file is used so the panel still opens.
     */
    @SuppressWarnings("deprecation")
    private SharedPreferences prefs() {
        try {
            return getSharedPreferences(Ipc.PREFS, Context.MODE_WORLD_READABLE);
        } catch (SecurityException notActive) {
            return getSharedPreferences(Ipc.PREFS, Context.MODE_PRIVATE);
        }
    }

    /**
     * One patcher command, one reply. Sent as a broadcast to the module's code inside VrShell
     * (Entry.CmdReceiver), which calls the native patcher and broadcasts the reply back to this
     * package. cb gets null when nothing answered within the timeout.
     */
    private void send(String cmd, Reply cb) {
        final int id = ++nextId;
        if (cb != null) {
            pending.put(id, cb);
            main.postDelayed(() -> {
                Reply r = pending.remove(id);
                if (r != null && !isDestroyed()) r.got(null);
            }, 2500);
        }
        sendBroadcast(new Intent(Ipc.ACTION_CMD).setPackage(Ipc.SHELL)
                .putExtra(Ipc.EXTRA_LINE, cmd).putExtra(Ipc.EXTRA_ID, id));
    }

    private final BroadcastReceiver replies = new BroadcastReceiver() {
        @Override
        public void onReceive(Context c, Intent in) {
            Reply r = pending.remove(in.getIntExtra(Ipc.EXTRA_ID, -1));
            if (r != null) r.got(in.getStringExtra(Ipc.EXTRA_REPLY));
        }
    };
}
