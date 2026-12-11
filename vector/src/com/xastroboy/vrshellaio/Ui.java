package com.xastroboy.vrshellaio;

import android.app.Activity;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.inputmethod.EditorInfo;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.Switch;
import android.widget.TextView;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * The panel's layout kit: a sidebar of pages on the left, one page at a time on the right, and
 * one-line rows (label and note on the left, the control on the right).
 *
 * Numbers are typed, never dragged: a row has a plain numeric box and a Set button, with no
 * minimum, maximum or step of its own.
 */
final class Ui {
    static final int BG = 0xFF101216, SIDE = 0xFF171A20, ROW = 0xFF1D2128, FG = 0xFFE8EAED, DIM = 0xFF8D949E,
                     ACCENT = 0xFF3D7BFF, FIELD = 0xFF0C0E11;

    interface OnNumber { void set(float v); }
    interface OnToggle { void set(boolean on); }
    interface OnChoice { void set(int index); }

    private final Activity a;
    private final LinearLayout nav;
    private final ScrollView host;
    private final boolean narrow;
    private final List<LinearLayout> pages = new ArrayList<>();
    private final List<TextView> tabs = new ArrayList<>();
    /** One line under the title: connection state and the result of the last action. */
    final TextView status;

    Ui(Activity activity, String title) {
        a = activity;
        // A wide window gets the sidebar; a narrow (phone-shaped) one gets a strip of tabs on top,
        // so the rows always have the full width.
        narrow = a.getResources().getConfiguration().screenWidthDp < 700;
        LinearLayout root = new LinearLayout(a);
        root.setOrientation(narrow ? LinearLayout.VERTICAL : LinearLayout.HORIZONTAL);
        root.setBackgroundColor(BG);

        LinearLayout side = new LinearLayout(a);
        side.setOrientation(LinearLayout.VERTICAL);
        side.setBackgroundColor(SIDE);
        side.setPadding(dp(14), dp(20), dp(14), dp(14));
        TextView t = text(title, 20, FG);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setPadding(dp(10), 0, 0, dp(4));
        side.addView(t);
        status = text("", 12, DIM);
        status.setLines(2);                                  // fixed height: a longer message must not push the layout around
        status.setEllipsize(android.text.TextUtils.TruncateAt.END);
        status.setPadding(dp(10), 0, dp(4), dp(16));
        side.addView(status);
        nav = new LinearLayout(a);
        host = new ScrollView(a);
        host.setFillViewport(true);
        if (narrow) {
            nav.setOrientation(LinearLayout.HORIZONTAL);
            android.widget.HorizontalScrollView strip = new android.widget.HorizontalScrollView(a);
            strip.setHorizontalScrollBarEnabled(false);
            strip.addView(nav);
            side.setPadding(dp(14), dp(14), dp(14), dp(10));
            status.setPadding(dp(10), 0, dp(4), dp(8));
            side.addView(strip);
            root.addView(side, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
            root.addView(host, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        } else {
            nav.setOrientation(LinearLayout.VERTICAL);
            side.addView(nav);
            root.addView(side, new LinearLayout.LayoutParams(dp(230), ViewGroup.LayoutParams.MATCH_PARENT));
            root.addView(host, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, 1f));
        }
        a.setContentView(root);
    }

    /** Add a page and its sidebar entry. The first page added is the one shown. */
    LinearLayout page(String name) {
        final int index = pages.size();
        LinearLayout p = new LinearLayout(a);
        p.setOrientation(LinearLayout.VERTICAL);
        p.setPadding(dp(24), dp(20), dp(24), dp(24));
        TextView h = text(name, 22, FG);
        h.setTypeface(Typeface.DEFAULT_BOLD);
        h.setPadding(dp(2), 0, 0, dp(12));
        p.addView(h);
        pages.add(p);

        TextView tab = text(name, 15, DIM);
        tab.setPadding(dp(12), dp(11), dp(12), dp(11));
        tab.setOnClickListener(v -> show(index));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                narrow ? ViewGroup.LayoutParams.WRAP_CONTENT : ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        if (narrow) { lp.rightMargin = dp(4); tab.setSingleLine(true); p.setPadding(dp(14), dp(14), dp(14), dp(20)); }
        else lp.bottomMargin = dp(2);
        nav.addView(tab, lp);
        tabs.add(tab);
        if (index == 0) show(0);
        return p;
    }

    void show(int index) {
        host.removeAllViews();
        host.addView(pages.get(index));
        host.scrollTo(0, 0);
        for (int i = 0; i < tabs.size(); i++) {
            boolean on = i == index;
            tabs.get(i).setTextColor(on ? 0xFFFFFFFF : DIM);
            tabs.get(i).setBackground(on ? round(ACCENT, 8) : null);
        }
    }

    /** A small heading that groups the rows under it. */
    void group(LinearLayout page, String name) {
        TextView t = text(name.toUpperCase(Locale.US), 11, DIM);
        t.setLetterSpacing(0.1f);
        t.setPadding(dp(4), dp(14), 0, dp(6));
        page.addView(t);
    }

    TextView note(LinearLayout page, String s) {
        TextView t = text(s, 12, DIM);
        t.setPadding(dp(4), 0, dp(4), dp(8));
        page.addView(t);
        return t;
    }

    /** label + note on the left; returns the row so the caller can append controls on the right. */
    private LinearLayout row(LinearLayout page, String label, String note, TextView[] noteOut) {
        LinearLayout r = new LinearLayout(a);
        r.setOrientation(LinearLayout.HORIZONTAL);
        r.setGravity(Gravity.CENTER_VERTICAL);
        r.setBackground(round(ROW, 10));
        r.setPadding(dp(14), dp(7), dp(10), dp(7));
        r.setMinimumHeight(dp(52));
        LinearLayout l = new LinearLayout(a);
        l.setOrientation(LinearLayout.VERTICAL);
        l.addView(text(label, 15, FG));
        TextView n = text(note == null ? "" : note, 11, DIM);
        if (note == null || note.isEmpty()) n.setVisibility(View.GONE);
        l.addView(n);
        if (noteOut != null) noteOut[0] = n;
        r.addView(l, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(6);
        page.addView(r, lp);
        return r;
    }

    static final class Num {
        EditText box;
        TextView note;
        LinearLayout row;
    }

    /** A numeric box with a Set button. The typed number is handed over as is. */
    Num number(LinearLayout page, String label, String note, OnNumber on) { return number(page, label, note, 0f, on); }

    /**
     * With step > 0 the box also gets − and + buttons that change the value by one step and
     * apply it at once. Any value can still be typed, negative ones included.
     */
    Num number(LinearLayout page, String label, String note, float step, OnNumber on) {
        Num n = new Num();
        TextView[] no = new TextView[1];
        n.row = row(page, label, note, no);
        n.note = no[0];
        EditText e = new EditText(a);
        e.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_FLAG_DECIMAL | InputType.TYPE_NUMBER_FLAG_SIGNED);
        e.setImeOptions(EditorInfo.IME_ACTION_DONE);
        e.setSingleLine(true);
        e.setTextColor(FG);
        e.setHintTextColor(DIM);
        e.setTextSize(16);
        e.setGravity(Gravity.END | Gravity.CENTER_VERTICAL);
        e.setSelectAllOnFocus(true);
        e.setBackground(round(FIELD, 8));
        e.setPadding(dp(10), dp(8), dp(10), dp(8));
        n.box = e;
        Runnable send = () -> {
            Float v = parse(e);
            if (v == null) { status.setText(label + ": not a number"); return; }
            on.set(v);
        };
        e.setOnEditorActionListener((tv, id, ev) -> {
            if (id == EditorInfo.IME_ACTION_DONE || id == EditorInfo.IME_ACTION_GO) { send.run(); return true; }
            return false;
        });
        Button minus = null, plus = null;
        if (step > 0f) {
            minus = small("−");
            plus = small("+");
            final float[] dir = { -step, step };
            final Button[] both = { minus, plus };
            for (int i = 0; i < 2; i++) {
                final float d = dir[i];
                both[i].setOnClickListener(v -> {
                    Float cur = parse(e);
                    // whole steps, so 0.1 + 0.2 shows 0.3 and not 0.30000001
                    float next = Math.round(((cur == null ? 0f : cur) + d) / step) * step;
                    next = Math.round(next * 10000f) / 10000f;
                    e.setText(fmt(next));
                    on.set(next);
                });
            }
            n.row.addView(minus);
        }
        LinearLayout.LayoutParams boxLp = new LinearLayout.LayoutParams(dp(narrow ? 96 : 130), ViewGroup.LayoutParams.WRAP_CONTENT);
        if (step > 0f) boxLp.leftMargin = dp(8);
        n.row.addView(e, boxLp);
        if (plus != null) n.row.addView(plus);
        Button b = small("Set");
        b.setOnClickListener(v -> send.run());
        n.row.addView(b);
        return n;
    }

    /** An extra button at the right end of a number row (Default, Resume…). */
    Button extra(Num n, String label) {
        Button b = small(label);
        n.row.addView(b);
        return b;
    }

    Switch toggle(LinearLayout page, String label, String note, OnToggle on) {
        LinearLayout r = row(page, label, note, null);
        Switch s = new Switch(a);
        s.setOnCheckedChangeListener((c, checked) -> { if (c.getTag() == null) on.set(checked); });
        r.addView(s);
        return s;
    }

    /** Set a switch without reporting it as a change made by the person. */
    static void setQuiet(Switch s, boolean on) {
        s.setTag(Boolean.TRUE);
        s.setChecked(on);
        s.setTag(null);
    }

    Spinner choice(LinearLayout page, String label, String note, String[] items, int selected, OnChoice on) {
        LinearLayout r = row(page, label, note, null);
        Spinner sp = new Spinner(a);
        ArrayAdapter<String> ad = new ArrayAdapter<>(a, android.R.layout.simple_spinner_item, items);
        ad.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        sp.setAdapter(ad);
        sp.setSelection(selected, false);
        sp.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            private int last = selected;
            @Override public void onItemSelected(AdapterView<?> p, View v, int pos, long id) {
                if (pos == last) return;
                last = pos;
                on.set(pos);
            }
            @Override public void onNothingSelected(AdapterView<?> p) { }
        });
        r.addView(sp, new LinearLayout.LayoutParams(dp(narrow ? 170 : 210),ViewGroup.LayoutParams.WRAP_CONTENT));
        return sp;
    }

    /** A row whose control is a single action button. */
    Button action(LinearLayout page, String label, String note, String buttonLabel) {
        LinearLayout r = row(page, label, note, null);
        Button b = small(buttonLabel);
        r.addView(b);
        return b;
    }

    /** A further button in the same row as `first`. */
    Button also(Button first, String label) {
        Button b = small(label);
        ((LinearLayout) first.getParent()).addView(b);
        return b;
    }

    TextView mono(LinearLayout page) {
        TextView t = text("", 13, FG);
        t.setTypeface(Typeface.MONOSPACE);
        t.setBackground(round(ROW, 10));
        t.setPadding(dp(14), dp(12), dp(14), dp(12));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(6);
        page.addView(t, lp);
        return t;
    }

    private Button small(String s) {
        Button b = new Button(a);
        b.setText(s);
        b.setAllCaps(false);
        b.setTextSize(14);
        b.setTextColor(0xFFFFFFFF);
        b.setBackground(round(0xFF2B313B, 8));
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setMinHeight(0);
        b.setMinimumHeight(0);
        b.setPadding(dp(14), dp(8), dp(14), dp(8));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.leftMargin = dp(8);
        b.setLayoutParams(lp);
        return b;
    }

    TextView text(String s, int sp, int color) {
        TextView t = new TextView(a);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(color);
        return t;
    }

    private GradientDrawable round(int color, int radiusDp) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(color);
        g.setCornerRadius(dp(radiusDp));
        return g;
    }

    int dp(int v) { return Math.round(v * a.getResources().getDisplayMetrics().density); }

    static Float parse(EditText box) {
        try {
            float v = Float.parseFloat(box.getText().toString().trim().replace(',', '.'));
            return Float.isNaN(v) || Float.isInfinite(v) ? null : v;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /** Shortest exact-looking form: 5 not 5.0, 0.05 not 0.050000001. */
    static String fmt(double v) {
        if (v == Math.rint(v) && Math.abs(v) < 1e15) return String.format(Locale.US, "%d", (long) v);
        return Float.toString((float) v);
    }
}
