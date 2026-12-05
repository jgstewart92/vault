package org.jste.vault;

import android.app.assist.AssistStructure;
import android.app.assist.AssistStructure.ViewNode;
import android.content.ComponentName;
import android.os.Build;
import android.view.autofill.AutofillId;

/* Form.java on the computer, under stand-in Android classes (android/test/stubs): the address a sign-in screen gets.
   A browser's package name alone gets no site's login; only a listed browser signed by its pinned
   certificate does, and a placeholder pin trusts nobody. Android 8 does not say a page's scheme, so an https
   login is not offered there (the page is taken as http). Prints PASS or FAIL lines, exits 1 on any FAIL. */
public final class FormCheck {
    static int failures, checks;
    static void check(boolean ok, String what) { checks++; if (!ok) failures++; System.out.println((ok ? "PASS " : "FAIL ") + what); }

    static AssistStructure screen(String pkg, String scheme) {
        ViewNode root = new ViewNode(); root.webDomain = "accounts.google.com"; root.webScheme = scheme;
        ViewNode user = new ViewNode(); user.id = new AutofillId(1); user.hints = new String[] {"username"}; user.inputType = 1;
        ViewNode pass = new ViewNode(); pass.id = new AutofillId(2); pass.hints = new String[] {"password"}; pass.inputType = 0x81;
        root.kids.add(user); root.kids.add(pass);
        return new AssistStructure(new ComponentName(pkg, pkg + ".Login"), root);
    }

    public static void main(String[] a) {
        final String pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        final byte[] pinned = new byte[32];
        for (int i = 0; i < 32; i++) pinned[i] = (byte) Integer.parseInt(pin.substring(2 * i, 2 * i + 2), 16);
        Form.Signer real = (pkg, sha) -> java.util.Arrays.equals(sha, pinned);    // installed, signed by the pinned key
        Form.Signer other = (pkg, sha) -> false;                                     // installed under the name, another key
        Build.VERSION.SDK_INT = 34;
        for (String pkg : new String[] {"com.android.browser", "us.spotco.fennec_dos", "com.brave.browser"}) {
            String u = Form.read(screen(pkg, "https"), real).uri();
            check(u.equals("androidapp://" + pkg), pkg + " with its digest a placeholder: " + u + " (no site's login)");
        }
        String u = Form.read(screen("com.evil.notes", "https"), real).uri();
        check(u.equals("androidapp://com.evil.notes"), "an app not listed: " + u);
        Form.BROWSERS.put("com.android.chrome", pin);
        u = Form.read(screen("com.android.chrome", "https"), real).uri();
        check(u.equals("https://accounts.google.com"), "a listed browser signed by its pinned certificate: " + u);
        u = Form.read(screen("com.android.chrome", "https"), other).uri();
        check(u.equals("androidapp://com.android.chrome"), "the same package name signed by another key: " + u);
        u = Form.read(screen("com.android.chrome", "https"), null).uri();
        check(u.equals("androidapp://com.android.chrome"), "no way to read signers: " + u);
        Build.VERSION.SDK_INT = 26;
        u = Form.read(screen("com.android.chrome", "http"), real).uri();
        check(u.equals("http://accounts.google.com"), "Android 8 (no scheme said): taken as http, not https: " + u);
        Build.VERSION.SDK_INT = 28;
        u = Form.read(screen("com.android.chrome", "http"), real).uri();
        check(u.equals("http://accounts.google.com"), "Android 9 says http: " + u);
        // The search for a login names who asks (row 11: a look-alike app was filled from it with no word of who asked)
        u = Form.read(screen("com.examp1e.bank", "https"), real).asker("Example Bank");
        check(u.equals("the app Example Bank (com.examp1e.bank)"), "an app claiming a site is named as the app, by its package: " + u);
        u = Form.read(screen("com.examp1e.bank", "https"), real).asker("com.examp1e.bank");
        check(u.equals("the app com.examp1e.bank"), "an app with no label of its own: " + u);
        u = Form.read(screen("com.android.chrome", "https"), real).asker("Chrome");
        check(u.equals("the site accounts.google.com"), "a trusted browser's page is named as the site: " + u);
        u = Form.read(screen("com.android.chrome", "https"), other).asker("Chrome");
        check(u.equals("the app Chrome (com.android.chrome)"), "a browser's name signed by another key is named as an app: " + u);
        System.out.println(failures == 0 ? "form PASS " + checks + " checks" : "form FAIL " + failures + " of " + checks);
        System.exit(failures == 0 ? 0 : 1);
    }
}
