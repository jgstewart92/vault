package org.jste.vault;

import android.content.Context;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.StateListDrawable;
import android.os.Build;
import android.text.Editable;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.inputmethod.InputMethodManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Built-in in-app secure keyboard for Vault's secret fields: zero third-party IME IPC, zero suggestions, zero key
 *  popups, zero haptics/sound, anti-tapjacking touch filtering on every key, optional cryptographic key shuffle,
 *  dedicated Crockford Base32 mode for recovery codes, and a 1-tap toggle to Android's system default keyboard. */
final class SecureKeyboard extends LinearLayout {
    static final String PREF = "secure_keyboard";

    private static final class Binding {
        final EditText field;
        final boolean codeMode;
        final String doneLabel;
        final Runnable onDone;
        Binding(EditText f, boolean code, String done, Runnable run) {
            field = f; codeMode = code; doneLabel = done; onDone = run;
        }
    }

    private final boolean compact;
    private final SecureKeyboardLayout layout;
    private final List<Binding> bindings = new ArrayList<>();
    private final TextView badge;
    private final Button shuffleBtn;
    private final Button switchBtn;
    private final LinearLayout grid;
    private Binding active;
    private boolean autoHide;

    SecureKeyboard(Context c, boolean compact) {
        super(c);
        this.compact = compact;
        this.layout = new SecureKeyboardLayout(false);
        setOrientation(VERTICAL);
        setBackgroundColor(Palette.RECESSED);
        setFilterTouchesWhenObscured(true);
        if (Build.VERSION.SDK_INT >= 26) setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);

        View sep = new View(c);
        sep.setBackgroundColor(Ui.SEPARATOR);
        addView(sep, new LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, Math.max(1, Ui.dp(c, 1))));

        LinearLayout bar = Ui.row(c);
        int padH = Ui.dp(c, compact ? 4 : 8);
        int padV = Ui.dp(c, compact ? 3 : 5);
        bar.setPadding(padH, padV, padH, padV);

        badge = Ui.text(c, "", compact ? 11 : 12, Ui.SUCCESS);
        Ui.ellipsize(badge);
        bar.addView(badge, Ui.fill());

        shuffleBtn = miniButton(c, "Shuffle", v -> {
            layout.setShuffled(!layout.shuffled);
            refresh();
        });
        bar.addView(shuffleBtn, Ui.beside(c));

        switchBtn = miniButton(c, "", v -> togglePreference());
        bar.addView(switchBtn, Ui.beside(c));
        addView(bar, Ui.wide());

        grid = new LinearLayout(c);
        grid.setOrientation(VERTICAL);
        grid.setPadding(Ui.dp(c, 2), 0, Ui.dp(c, 2), Ui.dp(c, compact ? 4 : 6));
        grid.setFilterTouchesWhenObscured(true);
        addView(grid, Ui.wide());

        refresh();
    }

    /** Default on Android phones: Vault's built-in secure keyboard is ON until the person chooses System default. */
    static boolean enabled(Context c) {
        return c.getSharedPreferences("vault", 0).getBoolean(PREF, true);
    }

    static void setEnabled(Context c, boolean on) {
        c.getSharedPreferences("vault", 0).edit().putBoolean(PREF, on).apply();
    }

    void setAutoHide(boolean on) {
        autoHide = on;
        if (on && active == null) setVisibility(GONE);
    }

    /** Attach a secret field to this keyboard. Hardware USB keyboards continue to work even while soft IME is suppressed. */
    void bind(EditText field, boolean codeMode, String doneLabel, Runnable onDone) {
        final Binding b = new Binding(field, codeMode, doneLabel, onDone);
        bindings.add(b);
        final boolean on = enabled(getContext());
        field.setShowSoftInputOnFocus(!on);
        field.setFilterTouchesWhenObscured(true);
        field.setOnFocusChangeListener((v, hasFocus) -> {
            if (hasFocus) activate(b);
        });
        field.setOnClickListener(v -> activate(b));
        if (active == null) {
            active = b;
            layout.setMode(codeMode ? SecureKeyboardLayout.MODE_CROCKFORD : SecureKeyboardLayout.MODE_QWERTY);
            refresh();
        }
    }

    /** Hide this keyboard when a non-secret field takes focus (for mixed screens like the item editor). */
    void hideOnFocus(EditText plainField) {
        plainField.setOnFocusChangeListener((v, hasFocus) -> {
            if (hasFocus && autoHide) {
                active = null;
                setVisibility(GONE);
            }
        });
    }

    private void activate(Binding b) {
        boolean modeChanged = active == null || active.codeMode != b.codeMode || !eq(active.doneLabel, b.doneLabel);
        active = b;
        boolean on = enabled(getContext());
        b.field.setShowSoftInputOnFocus(!on);
        if (autoHide) setVisibility(VISIBLE);
        if (on) hideIme(b.field);
        if (modeChanged) {
            layout.setMode(b.codeMode ? SecureKeyboardLayout.MODE_CROCKFORD : SecureKeyboardLayout.MODE_QWERTY);
        }
        refresh();
    }

    private void togglePreference() {
        boolean next = !enabled(getContext());
        setEnabled(getContext(), next);
        for (Binding b : bindings) b.field.setShowSoftInputOnFocus(!next);
        refresh();
        if (active != null) {
            if (next) hideIme(active.field);
            else showIme(active.field);
        }
    }

    private static void hideIme(View v) {
        if (v == null) return;
        InputMethodManager imm = (InputMethodManager) v.getContext().getSystemService(Context.INPUT_METHOD_SERVICE);
        if (imm != null && v.getWindowToken() != null) imm.hideSoftInputFromWindow(v.getWindowToken(), 0);
    }

    private static void showIme(EditText f) {
        if (f == null) return;
        f.setShowSoftInputOnFocus(true);
        f.requestFocus();
        InputMethodManager imm = (InputMethodManager) f.getContext().getSystemService(Context.INPUT_METHOD_SERVICE);
        if (imm != null) imm.showSoftInput(f, InputMethodManager.SHOW_IMPLICIT);
    }

    private static boolean eq(String a, String b) { return a == null ? b == null : a.equals(b); }

    private void refresh() {
        boolean on = enabled(getContext());
        if (on) {
            String tag = layout.mode == SecureKeyboardLayout.MODE_CROCKFORD ? "● Vault keyboard (code)"
                : layout.shuffled ? "● Vault keyboard (shuffled)" : "● Vault keyboard";
            badge.setText(tag);
            badge.setTextColor(Ui.SUCCESS);
            shuffleBtn.setVisibility(VISIBLE);
            styleMini(shuffleBtn, layout.shuffled);
            switchBtn.setText("System");
            styleMini(switchBtn, false);
            grid.setVisibility(VISIBLE);
            buildGrid();
        } else {
            badge.setText("○ System keyboard");
            badge.setTextColor(Ui.SECONDARY);
            shuffleBtn.setVisibility(GONE);
            switchBtn.setText("Use Vault keyboard");
            styleMini(switchBtn, true);
            grid.setVisibility(GONE);
            grid.removeAllViews();
        }
    }

    private void buildGrid() {
        Context c = getContext();
        grid.removeAllViews();
        String[][] rows = layout.rows();
        int keyH = Ui.dp(c, compact ? 36 : 42);
        int gap = Ui.dp(c, compact ? 2 : 3);

        // Rows 0, 1, 2: pure character rows
        for (int r = 0; r < 3; r++) {
            LinearLayout row = makeRow(c, gap);
            for (String ch : rows[r]) row.addView(charKey(c, ch), keyParams(1f, keyH, gap));
            grid.addView(row, Ui.wide());
        }

        // Row 3: mode left action + characters + backspace
        LinearLayout r3 = makeRow(c, gap);
        if (layout.mode == SecureKeyboardLayout.MODE_QWERTY) {
            String sl = layout.shift == SecureKeyboardLayout.SHIFT_CAPS ? "CAPS"
                : layout.shift == SecureKeyboardLayout.SHIFT_ONCE ? "SHFT" : "shft";
            Button sh = actionKey(c, sl, layout.shift != SecureKeyboardLayout.SHIFT_OFF, v -> {
                layout.cycleShift();
                refresh();
            });
            r3.addView(sh, keyParams(1.5f, keyH, gap));
        } else if (layout.mode == SecureKeyboardLayout.MODE_SYMBOLS) {
            Button abc = actionKey(c, "ABC", false, v -> {
                layout.setMode(SecureKeyboardLayout.MODE_QWERTY);
                refresh();
            });
            r3.addView(abc, keyParams(1.5f, keyH, gap));
        } else {
            r3.addView(charKey(c, "-"), keyParams(1.2f, keyH, gap));
        }
        for (String ch : rows[3]) r3.addView(charKey(c, ch), keyParams(1f, keyH, gap));
        Button del = actionKey(c, "Del", false, v -> backspace());
        del.setOnLongClickListener(v -> { clearField(); return true; });
        r3.addView(del, keyParams(1.5f, keyH, gap));
        grid.addView(r3, Ui.wide());

        // Row 4: mode switch, Clear, Space, Done (when bound or auto-hiding)
        LinearLayout r4 = makeRow(c, gap);
        if (layout.mode == SecureKeyboardLayout.MODE_CROCKFORD) {
            r4.addView(actionKey(c, "ABC", false, v -> {
                layout.setMode(SecureKeyboardLayout.MODE_QWERTY);
                refresh();
            }), keyParams(1.5f, keyH, gap));
        } else if (active != null && active.codeMode) {
            r4.addView(actionKey(c, "CODE", false, v -> {
                layout.setMode(SecureKeyboardLayout.MODE_CROCKFORD);
                refresh();
            }), keyParams(1.5f, keyH, gap));
        } else {
            String ml = layout.mode == SecureKeyboardLayout.MODE_SYMBOLS ? "ABC" : "?123";
            r4.addView(actionKey(c, ml, layout.mode == SecureKeyboardLayout.MODE_SYMBOLS, v -> {
                layout.toggleSymbols();
                refresh();
            }), keyParams(1.5f, keyH, gap));
        }
        r4.addView(actionKey(c, "Clear", false, v -> clearField()), keyParams(1.4f, keyH, gap));
        boolean hasDone = (active != null && active.onDone != null) || autoHide;
        r4.addView(actionKey(c, "Space", false, v -> insert(" ")), keyParams(hasDone ? 3.0f : 4.5f, keyH, gap));
        if (hasDone) {
            String doneText = active != null && active.doneLabel != null && !active.doneLabel.isEmpty() ? active.doneLabel : "Done";
            Button done = actionKey(c, doneText, true, v -> {
                if (active != null && active.onDone != null) active.onDone.run();
                else if (autoHide) setVisibility(GONE);
            });
            r4.addView(done, keyParams(2.0f, keyH, gap));
        }
        grid.addView(r4, Ui.wide());
    }

    private void insert(String s) {
        if (active == null) return;
        EditText f = active.field;
        Editable ed = f.getText();
        if (ed == null) return;
        int a = Math.max(0, f.getSelectionStart());
        int b = Math.max(0, f.getSelectionEnd());
        if (a > b) { int t = a; a = b; b = t; }
        ed.replace(a, b, s);
        int before = layout.shift;
        layout.onCharTyped();
        if (layout.shift != before) refresh();
    }

    private void backspace() {
        if (active == null) return;
        EditText f = active.field;
        Editable ed = f.getText();
        if (ed == null || ed.length() == 0) return;
        int a = Math.max(0, f.getSelectionStart());
        int b = Math.max(0, f.getSelectionEnd());
        if (a > b) { int t = a; a = b; b = t; }
        if (a != b) {
            ed.delete(a, b);
        } else if (a > 0) {
            int prev = Character.offsetByCodePoints(ed, a, -1);
            ed.delete(prev, a);
        }
    }

    private void clearField() {
        if (active == null) return;
        Editable ed = active.field.getText();
        if (ed == null || ed.length() == 0) return;
        char[] blank = new char[ed.length()];
        Arrays.fill(blank, ' ');
        ed.replace(0, ed.length(), new String(blank));
        ed.clear();
    }

    private LinearLayout makeRow(Context c, int gap) {
        LinearLayout r = new LinearLayout(c);
        r.setOrientation(HORIZONTAL);
        r.setGravity(Gravity.CENTER_VERTICAL);
        r.setFilterTouchesWhenObscured(true);
        r.setPadding(0, gap, 0, 0);
        return r;
    }

    private static LayoutParams keyParams(float weight, int height, int gap) {
        LayoutParams p = new LayoutParams(0, height, weight);
        p.leftMargin = gap / 2;
        p.rightMargin = gap / 2;
        return p;
    }

    private Button charKey(Context c, final String ch) {
        Button b = baseKey(c, ch, compact ? 15 : 17, false);
        b.setTypeface(Typeface.MONOSPACE);
        b.setOnClickListener(v -> insert(ch));
        return b;
    }

    private Button actionKey(Context c, String label, boolean accent, OnClickListener l) {
        Button b = baseKey(c, label, compact ? 12 : 13, accent);
        b.setTypeface(accent ? Typeface.DEFAULT_BOLD : Typeface.DEFAULT);
        b.setOnClickListener(l);
        return b;
    }

    private Button baseKey(Context c, String label, float sp, boolean accent) {
        Button b = new Button(c);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(sp);
        b.setTextColor(accent ? Ui.FOCUS : Ui.TEXT);
        b.setGravity(Gravity.CENTER);
        b.setPadding(0, 0, 0, 0);
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setMinHeight(0);
        b.setMinimumHeight(0);
        b.setStateListAnimator(null);
        b.setHapticFeedbackEnabled(false);
        b.setSoundEffectsEnabled(false);
        b.setFilterTouchesWhenObscured(true);
        b.setBackground(keyBg(c, accent));
        return b;
    }

    private Button miniButton(Context c, String label, OnClickListener l) {
        Button b = baseKey(c, label, compact ? 11 : 12, false);
        int ph = Ui.dp(c, compact ? 7 : 10);
        int pv = Ui.dp(c, compact ? 4 : 5);
        b.setPadding(ph, pv, ph, pv);
        b.setOnClickListener(l);
        return b;
    }

    private void styleMini(Button b, boolean accent) {
        b.setTextColor(accent ? Ui.FOCUS : Ui.TEXT);
        b.setBackground(keyBg(getContext(), accent));
    }

    private static Drawable keyBg(Context c, boolean accent) {
        StateListDrawable s = new StateListDrawable();
        s.addState(new int[] {android.R.attr.state_pressed}, Ui.box(c, Ui.HOVER, Ui.FOCUS, 2));
        s.addState(new int[] {}, Ui.box(c, accent ? Ui.ELEVATED : Ui.SURFACE, accent ? Ui.FOCUS : Ui.BOUNDARY, 1));
        return s;
    }
}
