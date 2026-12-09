package org.jste.vault;

import java.security.SecureRandom;
import java.util.Random;

/** Pure layout and state for Vault's built-in secure keyboard (QWERTY + number row, Symbols covering all 95 printable
 *  ASCII characters, and Crockford Base32 for recovery codes, plus optional Fisher-Yates key shuffle). Zero Android
 *  dependencies so the logic is verified directly on the host. */
final class SecureKeyboardLayout {
    static final int MODE_QWERTY = 0;
    static final int MODE_SYMBOLS = 1;
    static final int MODE_CROCKFORD = 2;

    static final int SHIFT_OFF = 0;
    static final int SHIFT_ONCE = 1;
    static final int SHIFT_CAPS = 2;

    private static final String[] BASE_DIGITS = {"1", "2", "3", "4", "5", "6", "7", "8", "9", "0"};
    private static final String[] BASE_LETTERS = {
        "q", "w", "e", "r", "t", "y", "u", "i", "o", "p",
        "a", "s", "d", "f", "g", "h", "j", "k", "l",
        "z", "x", "c", "v", "b", "n", "m"
    };
    private static final String[] BASE_SYMBOLS = {
        "!", "@", "#", "$", "%", "^", "&", "*", "(", ")",
        "-", "_", "=", "+", "[", "]", "{", "}", "\\", "|",
        ";", ":", "'", "\"", ",", ".", "<", ">",
        "/", "?", "`", "~"
    };
    private static final String[] BASE_CROCK_DIGITS = {"0", "1", "2", "3", "4", "5", "6", "7", "8", "9"};
    private static final String[] BASE_CROCK_LETTERS = {
        "A", "B", "C", "D", "E", "F", "G", "H",
        "J", "K", "M", "N", "P", "Q", "R", "S",
        "T", "V", "W", "X", "Y", "Z"
    };

    int mode;
    int shift;
    boolean shuffled;

    private String[] digits = BASE_DIGITS.clone();
    private String[] letters = BASE_LETTERS.clone();
    private String[] symbols = BASE_SYMBOLS.clone();
    private String[] crockDigits = BASE_CROCK_DIGITS.clone();
    private String[] crockLetters = BASE_CROCK_LETTERS.clone();

    SecureKeyboardLayout(boolean codeMode) {
        this.mode = codeMode ? MODE_CROCKFORD : MODE_QWERTY;
    }

    void setMode(int next) {
        mode = next;
        if (mode != MODE_QWERTY) shift = SHIFT_OFF;
    }

    void toggleSymbols() {
        if (mode == MODE_SYMBOLS) setMode(MODE_QWERTY);
        else setMode(MODE_SYMBOLS);
    }

    void cycleShift() {
        if (mode != MODE_QWERTY) return;
        shift = (shift + 1) % 3;
    }

    void onCharTyped() {
        if (mode == MODE_QWERTY && shift == SHIFT_ONCE) shift = SHIFT_OFF;
    }

    void setShuffled(boolean on) {
        setShuffled(on, on ? new SecureRandom() : null);
    }

    void setShuffled(boolean on, Random rng) {
        shuffled = on;
        digits = BASE_DIGITS.clone();
        letters = BASE_LETTERS.clone();
        symbols = BASE_SYMBOLS.clone();
        crockDigits = BASE_CROCK_DIGITS.clone();
        crockLetters = BASE_CROCK_LETTERS.clone();
        if (on) {
            Random r = rng != null ? rng : new SecureRandom();
            shuffle(digits, r);
            shuffle(letters, r);
            shuffle(symbols, r);
            shuffle(crockDigits, r);
            shuffle(crockLetters, r);
        }
    }

    private static void shuffle(String[] a, Random r) {
        for (int i = a.length - 1; i > 0; i--) {
            int j = r.nextInt(i + 1);
            String t = a[i];
            a[i] = a[j];
            a[j] = t;
        }
    }

    /** Four character rows for the current mode, shift state and shuffle order. */
    String[][] rows() {
        if (mode == MODE_CROCKFORD) {
            return new String[][] {
                slice(crockDigits, 0, 10, false),
                slice(crockLetters, 0, 8, false),
                slice(crockLetters, 8, 8, false),
                slice(crockLetters, 16, 6, false)
            };
        }
        if (mode == MODE_SYMBOLS) {
            return new String[][] {
                slice(symbols, 0, 10, false),
                slice(symbols, 10, 10, false),
                slice(symbols, 20, 8, false),
                slice(symbols, 28, 4, false)
            };
        }
        boolean upper = shift != SHIFT_OFF;
        return new String[][] {
            slice(digits, 0, 10, false),
            slice(letters, 0, 10, upper),
            slice(letters, 10, 9, upper),
            slice(letters, 19, 7, upper)
        };
    }

    private static String[] slice(String[] src, int off, int len, boolean upper) {
        String[] out = new String[len];
        for (int i = 0; i < len; i++) {
            String s = src[off + i];
            out[i] = upper ? s.toUpperCase(java.util.Locale.ROOT) : s;
        }
        return out;
    }
}
