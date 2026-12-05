package org.jste.vault;

import android.content.Context;
import android.view.inputmethod.InputMethodInfo;
import android.view.inputmethod.InputMethodManager;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/* Ui.noKeyboard on the computer (keyboard_check.sh puts the method's own text into KeyboardProbe), under stand-in Android
   classes: the line "no keyboard app" is said when the device lists no input method (as on a Rigol oscilloscope's
   Android 7.1.2), and never on a device with one. Prints PASS or FAIL lines, exits 1 on any FAIL. */
public final class KeyboardCheck {
    static int failures, checks;
    static void check(boolean ok, String what) { checks++; if (!ok) failures++; System.out.println((ok ? "PASS " : "FAIL ") + what); }

    static Context device(InputMethodManager m) {
        return new Context() {
            @Override public Object getSystemService(String name) { return Context.INPUT_METHOD_SERVICE.equals(name) ? m : null; }
        };
    }

    public static void main(String[] a) {
        List<InputMethodInfo> none = Collections.emptyList();
        check(KeyboardProbe.noKeyboard(device(new InputMethodManager(none))), "no input method enabled (imis=[]): no keyboard app");
        check(KeyboardProbe.noKeyboard(device(new InputMethodManager(null))), "no list of input methods: no keyboard app");
        check(KeyboardProbe.noKeyboard(device(null)), "no input method service: no keyboard app");
        check(!KeyboardProbe.noKeyboard(device(new InputMethodManager(Arrays.asList(new InputMethodInfo("com.samsung.android.honeyboard/.service.HoneyBoardService"))))),
            "one input method enabled (a phone's keyboard): a keyboard app, no line");
        check(!KeyboardProbe.noKeyboard(device(new InputMethodManager(Arrays.asList(new InputMethodInfo("com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME"),
            new InputMethodInfo("com.google.android.googlequicksearchbox/com.google.android.voicesearch.ime.VoiceInputMethodService"))))),
            "two input methods enabled: a keyboard app, no line");
        System.out.println("keyboard logic " + (checks - failures) + " of " + checks);
        if (failures > 0) System.exit(1);
    }
}
