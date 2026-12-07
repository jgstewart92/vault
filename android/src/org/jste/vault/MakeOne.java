package org.jste.vault;

import java.util.Arrays;

/** The first setup's "Make one for me", apart from the screen so it is tested on the computer
 *  (android/test/setup_check.sh). The core makes it (session "suggest", tools.c master_generate); here it is only shown,
 *  and put in the two fields on Use: never on the clipboard, and no vault is made until the screen's Make. SECONDS
 *  after it was made it is wiped, with any field that holds it, and the screen shows only Resume, which makes a new one. */
final class MakeOne {
    static final long SECONDS = 300;

    /** The core's answer: {password, said}, or null when none was made. */
    interface Maker { String[] make(boolean characters); }
    /** A field on the screen. */
    interface Box { CharSequence get(); void set(CharSequence s); }

    long seconds = SECONDS;   // tests shorten it
    boolean characters, gone;
    String said = "";
    private char[] made = new char[0];
    private long at;

    boolean has() { return made.length > 0; }
    String shown() { return new String(made); }

    /** A new one (Make one for me, Another, Resume): the old one wiped first, the time from now (ms). */
    boolean make(Maker m, long now, Box a, Box b) {
        forget(a, b, false);
        String[] r = m.make(characters);
        if (r == null || r[0] == null || r[0].isEmpty()) return false;
        made = r[0].toCharArray();
        said = r[1] == null ? "" : r[1];
        at = now;
        return true;
    }

    /** Use this password: both fields hold it; nothing else happens. */
    void use(Box a, Box b) {
        if (!has()) return;
        a.set(shown());
        b.set(shown());
    }

    /** True when its time ran out now: wiped, and only Resume is to show. */
    boolean tick(long now, Box a, Box b) {
        if (!has() || now - at < seconds * 1000) return false;
        forget(a, b, true);
        return true;
    }

    /** Wiped, with the fields that hold it; gone: only Resume shows until a new one is made. */
    void forget(Box a, Box b, boolean gone) {
        if (has()) {
            String m = shown();
            for (Box x : new Box[] {a, b}) if (x != null && x.get().toString().contains(m)) x.set("");
        }
        Arrays.fill(made, '\0');
        made = new char[0];
        said = "";
        this.gone = gone;
    }
}
