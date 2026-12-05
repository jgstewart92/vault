package org.jste.vault;

import android.content.Context;
import android.graphics.Insets;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.StateListDrawable;
import android.os.Build;
import android.text.InputType;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.view.WindowInsets;
import android.view.inputmethod.InputMethodInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.util.List;

/** The palette (from Palette.java: generated, never a copied value) and plain views: no ripples, no
    animation, state shown at once. */
final class Ui {
    private Ui() {}
    static final int BACKGROUND = Palette.BACKGROUND, SURFACE = Palette.SURFACE, ELEVATED = Palette.ELEVATED,
        HOVER = Palette.HOVER, SEPARATOR = Palette.SEPARATOR, BOUNDARY = Palette.BOUNDARY, TEXT = Palette.TEXT,
        SECONDARY = Palette.SECONDARY, HEADING = Palette.HEADING, FOCUS = Palette.FOCUS, SUCCESS = Palette.SUCCESS,
        WARNING = Palette.WARNING, ERROR = Palette.ERROR;
    static final String MASK = "••••••••";

    static int dp(Context c, float v) { return Math.round(v * c.getResources().getDisplayMetrics().density); }

    /** An activity's content, kept clear of the status and navigation bars, the camera cutout and the keyboard: Android 15
        and up lay an app targeting them out under all of these (edge to edge). Its own padding is kept, the bars' added.
        Older Android lays the window out between the bars itself: nothing changes there. */
    static void clearOfBars(View v) {
        if (Build.VERSION.SDK_INT < 35) return;
        final int left = v.getPaddingLeft(), top = v.getPaddingTop(), right = v.getPaddingRight(), bottom = v.getPaddingBottom();
        v.setOnApplyWindowInsetsListener((view, insets) -> {
            Insets bars = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
            view.setPadding(left + bars.left, top + bars.top, right + bars.right, bottom + bars.bottom);
            return WindowInsets.CONSUMED;
        });
    }

    static GradientDrawable box(Context c, int fill, int stroke, int width) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(fill);
        g.setStroke(dp(c, width), stroke);
        g.setCornerRadius(dp(c, 4));
        return g;
    }

    private static Drawable states(Context c, int state, Drawable on, Drawable off) {
        StateListDrawable s = new StateListDrawable();
        s.addState(new int[] {state}, on);
        s.addState(new int[] {}, off);
        return s;
    }

    static TextView text(Context c, CharSequence s, float sp, int color) {
        TextView t = new TextView(c);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(color);
        return t;
    }

    static TextView mono(Context c, CharSequence s, float sp, int color) {
        TextView t = text(c, s, sp, color);
        t.setTypeface(Typeface.MONOSPACE);
        return t;
    }

    /** A screen's title, at its top: bold, heading yellow; known by its place and size too. */
    static TextView title(Context c, CharSequence s) {
        TextView t = text(c, s, 22, HEADING);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setPadding(0, 0, 0, dp(c, 8));
        return t;
    }

    static Button button(Context c, String label, View.OnClickListener l) {
        Button b = new Button(c);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(15);
        b.setTextColor(TEXT);
        b.setStateListAnimator(null);
        b.setBackground(states(c, android.R.attr.state_pressed, box(c, HOVER, FOCUS, 2), box(c, SURFACE, BOUNDARY, 1)));
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setMinHeight(dp(c, 44));
        b.setMinimumHeight(dp(c, 44));
        b.setPadding(dp(c, 12), 0, dp(c, 12), 0);
        b.setOnClickListener(l);
        return b;
    }

    /* Every field and check box vault shows has no autofill type, so no autofill service (another password manager) is
       asked to fill or save it. Android 14 and up may ask the service even for views not important for autofill (a
       device setting, autofill/trigger_fill_request_on_unimportant_view: on in some phones' Android 16), which the
       windows' flag (Native.secure) alone does not stop; a view with no autofill type is never offered (View.isAutofillable). */
    static EditText field(Context c, String hint, int inputType) {
        EditText e = new EditText(c) {
            @Override public int getAutofillType() { return AUTOFILL_TYPE_NONE; }
        };
        e.setHint(hint);
        e.setHintTextColor(SECONDARY);
        e.setTextColor(TEXT);
        e.setTextSize(16);
        e.setInputType(inputType);   /* one line unless multi-line; never setSingleLine after it: that unmasks a password field */
        e.setBackground(states(c, android.R.attr.state_focused, box(c, SURFACE, FOCUS, 2), box(c, SURFACE, BOUNDARY, 1)));
        e.setPadding(dp(c, 10), dp(c, 10), dp(c, 10), dp(c, 10));
        if (secret(inputType)) e.setTypeface(Typeface.MONOSPACE);
        if (secret(inputType)) e.setImeOptions(e.getImeOptions() | android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        return e;
    }

    /** No keyboard app (no input method enabled): Android never shows an on-screen keyboard, so nothing can be typed
        but from a USB keyboard. A Rigol oscilloscope's Android 7.1.2 has none (its logcat: "All the enabled IMEs are
        gone", imis=[]). An enabled one whose app was removed is not listed: Android lists only those installed. */
    static boolean noKeyboard(Context c) {
        InputMethodManager m = (InputMethodManager) c.getSystemService(Context.INPUT_METHOD_SERVICE);
        List<InputMethodInfo> on = m == null ? null : m.getEnabledInputMethodList();
        return on == null || on.isEmpty();
    }

    static final String NO_KEYBOARD = "This device has no keyboard app. Plug in a USB keyboard to type.";

    /** Above fields that must be typed into (a master password, a recovery code, an item): said only on a device with no
        keyboard app, gone otherwise. The fields stay as they are: a USB keyboard types into them without one. */
    static TextView keyboardLine(Context c) {
        TextView t = text(c, NO_KEYBOARD, 14, WARNING);
        t.setPadding(0, 0, 0, dp(c, 8));
        if (!noKeyboard(c)) t.setVisibility(View.GONE);
        return t;
    }

    static boolean secret(int inputType) {
        int v = inputType & InputType.TYPE_MASK_VARIATION;
        return v == InputType.TYPE_TEXT_VARIATION_PASSWORD || v == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD;
    }

    static final int PASSWORD = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD;
    static final int PLAIN = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS;
    static final int LINES = PLAIN | InputType.TYPE_TEXT_FLAG_MULTI_LINE;
    static final int CODE = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD;   // a recovery code: shown, not learned

    static LinearLayout column(Context c, int padding) {
        LinearLayout l = new LinearLayout(c);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setPadding(dp(c, padding), dp(c, padding), dp(c, padding), dp(c, padding));
        return l;
    }

    static LinearLayout row(Context c) {
        LinearLayout l = new LinearLayout(c);
        l.setOrientation(LinearLayout.HORIZONTAL);
        l.setGravity(Gravity.CENTER_VERTICAL);
        return l;
    }

    static LinearLayout.LayoutParams wide() { return new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT); }
    static LinearLayout.LayoutParams fill() { return new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f); }
    static LinearLayout.LayoutParams gap(Context c, int top) {
        LinearLayout.LayoutParams p = wide();
        p.topMargin = dp(c, top);
        return p;
    }
    static LinearLayout.LayoutParams beside(Context c) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        p.leftMargin = dp(c, 6);
        return p;
    }

    static void ellipsize(TextView t) {
        t.setSingleLine(true);
        t.setEllipsize(TextUtils.TruncateAt.END);
    }
}
