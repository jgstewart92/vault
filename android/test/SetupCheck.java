package org.jste.vault;

/** MakeOne and Places on the computer (setup_check.sh): the first setup's made password and where a
 *  saved copy lands. Each failure names its promise. */
public final class SetupCheck {
    static int failures, checks;
    static void check(boolean ok, String what) { checks++; if (!ok) { failures++; System.out.println("FAIL " + what); } }

    static final class Field implements MakeOne.Box {
        StringBuilder text = new StringBuilder();
        public CharSequence get() { return text; }
        public void set(CharSequence s) { text.setLength(0); text.append(s); }
    }

    public static void main(String[] args) {
        int[] draws = {0};
        MakeOne.Maker core = chars -> {   // a stand-in for the core's "suggest": a different one each time
            draws[0]++;
            return new String[] {(chars ? "Q7#kd9!Lm2@xZ4$pR8&w" : "Kabot-Lemuz-Rifap-Sodev-Tinak") + draws[0], "about 87 bits"};
        };
        MakeOne one = new MakeOne();
        Field a = new Field(), b = new Field();
        check(one.make(core, 0, a, b) && one.has() && a.text.length() == 0 && b.text.length() == 0, "made: shown, the fields untouched");
        String first = one.shown();
        one.use(a, b);
        check(a.text.toString().equals(first) && b.text.toString().equals(first), "use: both fields hold it");
        check(!one.tick(299_999, a, b) && one.has(), "before 5 minutes it stays");
        check(one.tick(300_000, a, b), "at 5 minutes it goes");
        check(!one.has() && one.shown().isEmpty() && one.said.isEmpty() && one.gone, "gone: wiped, only Resume");
        check(a.text.length() == 0 && b.text.length() == 0, "gone: the fields that held it are empty");
        Field own = new Field();
        own.set("my own long password");
        one.make(core, 400_000, own, b);
        one.tick(700_000, own, b);
        check(own.text.toString().equals("my own long password"), "gone: a field holding one's own password is left");
        check(one.make(core, 800_000, a, b) && !one.shown().equals(first) && !one.gone, "Resume: a new one, never the old");
        String second = one.shown();
        check(!one.tick(800_000 + 299_999, a, b), "a new one starts its own 5 minutes");
        one.make(core, 900_000, a, b);
        check(!one.shown().equals(second) && !one.tick(900_000 + 299_999, a, b), "Another restarts the 5 minutes");
        one.seconds = 1;
        check(one.tick(901_000, a, b), "a test can shorten the time");

        // where a copy lands (VaultActivity.onThisPhone)
        check(Places.onThisPhone("com.android.providers.downloads.documents", "raw:/x"), "Downloads is this phone");
        check(Places.onThisPhone("com.android.providers.media.documents", "document:12"), "the media store is this phone");
        check(Places.onThisPhone("com.termux.documents", "/data/data/com.termux/files/usr/v"), "Termux's folder is this phone");
        check(Places.onThisPhone("com.android.externalstorage.documents", "primary:Documents/v"), "primary shared storage is this phone");
        check(!Places.onThisPhone("com.android.externalstorage.documents", "1A2B-3C4D:v"), "an SD card or USB stick is elsewhere");
        check(!Places.onThisPhone("com.google.android.apps.docs.storage", "doc=encoded=x"), "a cloud drive is elsewhere");
        check(Places.onThisPhone("org.example.someapp.documents", "x"), "a provider vault cannot place counts as this phone");
        check(!Places.onThisPhone(null, null), "no provider: elsewhere");
        System.out.println(failures == 0 ? "setup PASS " + checks + " checks" : "setup FAIL " + failures + " of " + checks);
        System.exit(failures == 0 ? 0 : 1);
    }
}
