package org.jste.vault;

import java.util.HashSet;
import java.util.Random;
import java.util.Set;

/** Host-side verification of SecureKeyboardLayout (zero Android runtime needed):
 *  - every printable ASCII character (0x21..0x7E) is reachable across QWERTY lower/upper + Symbols, with zero duplicates;
 *  - Crockford Base32 mode has exactly 32 symbols and excludes I, L, O, U;
 *  - Shift releases after one character while Caps Lock stays active;
 *  - Cryptographic shuffle produces a valid bijection (same exact character set, different order) and unshuffle restores standard layout. */
public final class SecureKeyboardCheck {
    private static int checks, failures;

    private static void check(boolean ok, String what) {
        checks++;
        if (!ok) {
            failures++;
            System.out.println("FAIL " + what);
        }
    }

    private static Set<String> collect(String[][] rows) {
        Set<String> s = new HashSet<>();
        for (String[] r : rows) for (String k : r) s.add(k);
        return s;
    }

    private static int count(String[][] rows) {
        int n = 0;
        for (String[] r : rows) n += r.length;
        return n;
    }

    private static String flat(String[][] rows) {
        StringBuilder b = new StringBuilder();
        for (String[] r : rows) for (String k : r) b.append(k);
        return b.toString();
    }

    public static void main(String[] args) {
        SecureKeyboardLayout k = new SecureKeyboardLayout(false);
        check(k.mode == SecureKeyboardLayout.MODE_QWERTY && k.shift == SecureKeyboardLayout.SHIFT_OFF && !k.shuffled,
            "default starts in unshuffled lowercase QWERTY");

        String[][] lower = k.rows();
        check(lower.length == 4 && lower[0].length == 10 && lower[1].length == 10 && lower[2].length == 9 && lower[3].length == 7,
            "QWERTY row geometry 10/10/9/7 (digits always visible)");
        check("1".equals(lower[0][0]) && "0".equals(lower[0][9]) && "q".equals(lower[1][0]) && "m".equals(lower[3][6]),
            "standard QWERTY ordering");

        Set<String> allAscii = new HashSet<>();
        allAscii.add(" ");   // Space bar on bottom row
        allAscii.addAll(collect(lower));

        // Shift once -> uppercase -> auto-releases after one typed char
        k.cycleShift();
        check(k.shift == SecureKeyboardLayout.SHIFT_ONCE, "first shift press enables SHIFT_ONCE");
        String[][] upper = k.rows();
        check("Q".equals(upper[1][0]) && "M".equals(upper[3][6]) && "1".equals(upper[0][0]), "SHIFT_ONCE uppercases letters only");
        allAscii.addAll(collect(upper));
        k.onCharTyped();
        check(k.shift == SecureKeyboardLayout.SHIFT_OFF, "SHIFT_ONCE releases after one typed character");

        // Double shift -> Caps Lock -> stays on after typed char -> third press turns off
        k.cycleShift();
        k.cycleShift();
        check(k.shift == SecureKeyboardLayout.SHIFT_CAPS, "second shift press enables SHIFT_CAPS");
        k.onCharTyped();
        check(k.shift == SecureKeyboardLayout.SHIFT_CAPS, "SHIFT_CAPS persists across typed characters");
        k.cycleShift();
        check(k.shift == SecureKeyboardLayout.SHIFT_OFF, "third shift press returns to SHIFT_OFF");

        // Symbols page: exact 32 ASCII punctuation symbols, zero duplicates
        k.toggleSymbols();
        check(k.mode == SecureKeyboardLayout.MODE_SYMBOLS, "toggleSymbols enters MODE_SYMBOLS");
        String[][] sym = k.rows();
        Set<String> symSet = collect(sym);
        check(count(sym) == 32 && symSet.size() == 32, "symbols page holds 32 distinct keys");
        allAscii.addAll(symSet);
        check(allAscii.size() == 95, "all 95 printable ASCII characters reachable (got " + allAscii.size() + ")");
        for (int cp = 0x20; cp <= 0x7E; cp++) {
            String ch = String.valueOf((char) cp);
            check(allAscii.contains(ch), "ASCII char reachable: " + ch);
        }
        k.toggleSymbols();
        check(k.mode == SecureKeyboardLayout.MODE_QWERTY, "second toggleSymbols returns to MODE_QWERTY");

        // Crockford Base32 mode: exact 32 characters, zero I/L/O/U
        SecureKeyboardLayout ck = new SecureKeyboardLayout(true);
        check(ck.mode == SecureKeyboardLayout.MODE_CROCKFORD, "codeMode starts in MODE_CROCKFORD");
        String[][] cr = ck.rows();
        Set<String> crSet = collect(cr);
        check(count(cr) == 32 && crSet.size() == 32, "Crockford holds 32 distinct keys");
        for (String bad : new String[] {"I", "L", "O", "U"}) {
            check(!crSet.contains(bad), "Crockford excludes ambiguous letter " + bad);
        }

        // Shuffle mode: bijection (exact same keys, different layout) across all 3 modes; unshuffle restores exact standard order
        String baseQwerty = flat(lower);
        k.setShuffled(true, new Random(42L));
        check(k.shuffled, "shuffle flag set");
        String[][] shQwerty = k.rows();
        check(collect(shQwerty).equals(collect(lower)) && count(shQwerty) == 36, "shuffled QWERTY preserves exact 36-key bijection");
        check(!flat(shQwerty).equals(baseQwerty), "shuffled QWERTY permutes key positions");

        k.setMode(SecureKeyboardLayout.MODE_SYMBOLS);
        String[][] shSym = k.rows();
        check(collect(shSym).equals(symSet) && count(shSym) == 32, "shuffled Symbols preserves exact 32-key bijection");
        check(!flat(shSym).equals(flat(sym)), "shuffled Symbols permutes key positions");

        ck.setShuffled(true, new Random(99L));
        String[][] shCr = ck.rows();
        check(collect(shCr).equals(crSet) && count(shCr) == 32, "shuffled Crockford preserves exact 32-key bijection");
        check(!flat(shCr).equals(flat(cr)), "shuffled Crockford permutes key positions");

        k.setMode(SecureKeyboardLayout.MODE_QWERTY);
        k.setShuffled(false, null);
        check(!k.shuffled && flat(k.rows()).equals(baseQwerty), "disabling shuffle restores exact standard QWERTY order");

        // Default SecureRandom path works without throwing
        k.setShuffled(true);
        check(k.shuffled && collect(k.rows()).equals(collect(lower)), "SecureRandom shuffle succeeds and preserves bijection");

        System.out.println(failures == 0 ? "secure-keyboard PASS " + checks + " checks" : "secure-keyboard FAIL " + failures + " of " + checks);
        System.exit(failures == 0 ? 0 : 1);
    }
}
