package org.jste.vault;

import android.annotation.TargetApi;
import android.app.assist.AssistStructure;
import android.app.assist.AssistStructure.ViewNode;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import android.text.InputType;
import android.util.Pair;
import android.view.View;
import android.view.ViewStructure.HtmlInfo;
import android.view.autofill.AutofillId;
import android.view.autofill.AutofillValue;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** A sign-in form as Android's autofill sees it: the username and password fields, what they hold, and whose they
    are. */
@TargetApi(26)
final class Form {
    /** Browsers, whose pages' domains are taken as given, each pinned to the SHA-256 of its signing certificate (hex,
        lowercase, no colons): an app installed under a browser's package name but signed by another key is an app like
        any other. Any other app gets androidapp://its.package: an app can claim any web domain in its own views, so a
        site's login is never offered to it. A browser listed with PLACEHOLDER (no digest known) is not trusted, so no
        web login is offered in it until its digest is filled in from the browser installed on a phone:
        `adb shell pm path PACKAGE`, adb pull of that APK, `apksigner verify --print-certs` on it ("certificate SHA-256
        digest"). */
    static final String PLACEHOLDER = "PLACEHOLDER";
    static final Map<String, String> BROWSERS = new HashMap<>();
    static {
        for (String p : new String[] {
                "com.android.chrome", "com.chrome.beta", "com.chrome.dev", "com.chrome.canary", "org.chromium.chrome",
                "org.mozilla.firefox", "org.mozilla.firefox_beta", "org.mozilla.fenix", "org.mozilla.focus", "org.mozilla.klar",
                "com.sec.android.app.sbrowser", "com.sec.android.app.sbrowser.beta", "com.brave.browser", "com.microsoft.emmx",
                "com.opera.browser", "com.opera.mini.native", "com.vivaldi.browser", "com.duckduckgo.mobile.android",
                "com.kiwibrowser.browser", "com.ecosia.android", "com.heytap.browser", "com.android.browser", "org.mozilla.fennec_fdroid",
                "us.spotco.fennec_dos", "org.ironfoxoss.ironfox", "app.vanadium.browser", "org.bromite.bromite", "com.cookiegames.smartcookie"})
            BROWSERS.put(p, PLACEHOLDER);
        // Read with apksigner from each browser's APK as installed on three phones: one signer, no rotation lineage,
        // the same digest on every phone that has it. The other browsers are placeholders.
        BROWSERS.put("com.android.chrome", "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83");
        BROWSERS.put("org.mozilla.firefox", "a78b62a5165b4494b2fead9e76a280d22d937fee6251aece599446b2ea319b04");
        BROWSERS.put("com.sec.android.app.sbrowser", "34df0e7a9f1cf1892e45c056b4973cd81ccf148a4050d11aea4ac5a65f900a42");
        BROWSERS.put("com.heytap.browser", "a8fea4cafb9332da26b8e6810817c1da90a5030e35a60a79e06c9097aac6a442");
    }

    /** Whether an installed package is signed by the certificate whose SHA-256 is given: on Android 9 and up through
        PackageManager.hasSigningCertificate (signing-certificate rotation included), before it through GET_SIGNATURES,
        where a package with more than one signer is refused. */
    interface Signer { boolean signedBy(String packageName, byte[] sha256); }

    static Signer signer(PackageManager pm) {
        return (pkg, sha256) -> {
            try {
                if (Build.VERSION.SDK_INT >= 28) return pm.hasSigningCertificate(pkg, sha256, PackageManager.CERT_INPUT_SHA256);
                @SuppressWarnings("deprecation") Signature[] sigs = pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES).signatures;
                return sigs != null && sigs.length == 1 && MessageDigest.isEqual(MessageDigest.getInstance("SHA-256").digest(sigs[0].toByteArray()), sha256);
            } catch (PackageManager.NameNotFoundException | NoSuchAlgorithmException | RuntimeException e) {
                return false;
            }
        };
    }

    /** A listed browser whose pinned certificate signs it. */
    static boolean trustedBrowser(String packageName, Signer signer) {
        String pin = BROWSERS.get(packageName);
        if (pin == null || pin.equals(PLACEHOLDER) || signer == null || !pin.matches("[0-9a-f]{64}")) return false;
        byte[] want = new byte[32];
        for (int i = 0; i < 32; i++) want[i] = (byte) Integer.parseInt(pin.substring(2 * i, 2 * i + 2), 16);
        return signer.signedBy(packageName, want);
    }

    private enum Kind { USER, PASSWORD, TEXT, OTHER }

    String packageName = "", webDomain, webScheme;
    private boolean browser;   // a listed browser, its signing certificate checked
    AutofillId user, password;
    String userValue = "", passwordValue = "";
    private AutofillId lastText;
    private String lastTextValue = "";
    private boolean userByPlace;

    static Form read(AssistStructure s, Signer signer) {
        if (s == null) return null;
        Form f = new Form();
        if (s.getActivityComponent() != null) f.packageName = s.getActivityComponent().getPackageName();
        f.browser = trustedBrowser(f.packageName, signer);
        for (int i = 0; i < s.getWindowNodeCount(); i++) f.walk(s.getWindowNodeAt(i).getRootViewNode());
        return f;
    }

    boolean usable() { return user != null || password != null; }

    /** A browser extension's own page, such as Vault's popup in Firefox: Android 9 and up report its scheme. */
    boolean extensionPage() { return "moz-extension".equals(webScheme) || "chrome-extension".equals(webScheme); }

    /** The address a login is matched by: the page in a browser, else the app. Android 8 does not say a page's scheme:
        taken as http there, so an https login is never offered on what may be a plain-http page. */
    String uri() {
        if (webDomain != null && browser)
            return (webScheme == null || webScheme.isEmpty() ? "http" : webScheme) + "://" + webDomain;
        return "androidapp://" + packageName;
    }

    /** Who asks for a fill, as the search for a login says it: the site only when a trusted browser shows it, else the
        app by its package name, which Android keeps unique (its label, any app's own choice, never alone). */
    String asker(String appLabel) {
        if (uri().startsWith("http")) return "the site " + webDomain;
        boolean named = appLabel != null && !appLabel.isEmpty() && !appLabel.equals(packageName);
        return "the app " + (named ? appLabel + " (" + packageName + ")" : packageName);
    }

    AutofillId[] ids() {
        List<AutofillId> l = new ArrayList<>();
        if (user != null) l.add(user);
        if (password != null) l.add(password);
        return l.toArray(new AutofillId[0]);
    }

    private void walk(ViewNode n) {
        if (n == null) return;
        if (webDomain == null && n.getWebDomain() != null && !n.getWebDomain().isEmpty()) {
            webDomain = n.getWebDomain();
            if (Build.VERSION.SDK_INT >= 28) webScheme = n.getWebScheme();
        }
        AutofillId id = n.getAutofillId();
        if (id != null && n.getAutofillType() == View.AUTOFILL_TYPE_TEXT && n.getVisibility() == View.VISIBLE) {
            switch (kind(n)) {
                case PASSWORD:
                    if (password == null) {
                        password = id;
                        passwordValue = value(n);
                        if (user == null && lastText != null) { user = lastText; userValue = lastTextValue; userByPlace = true; }
                    }
                    break;
                case USER:
                    if (user == null || userByPlace) { user = id; userValue = value(n); userByPlace = false; }
                    break;
                case TEXT:
                    if (password == null) { lastText = id; lastTextValue = value(n); }
                    else if (user == null) { user = id; userValue = value(n); userByPlace = true; }   // username field after the password
                    break;
                default:
                    break;
            }
        }
        for (int i = 0; i < n.getChildCount(); i++) walk(n.getChildAt(i));
    }

    private static String value(ViewNode n) {
        AutofillValue v = n.getAutofillValue();
        if (v != null && v.isText()) return v.getTextValue().toString();
        CharSequence t = n.getText();
        return t == null ? "" : t.toString();
    }

    private static boolean userWord(String s) {
        String x = s.toLowerCase(Locale.ROOT);
        return x.contains("user") || x.contains("email") || x.contains("e-mail") || x.contains("login") || x.contains("account");
    }

    private static boolean passwordWord(String s) {
        String x = s.toLowerCase(Locale.ROOT);
        return x.contains("password") || x.contains("passwd") || x.contains("pwd");
    }

    private static String attribute(HtmlInfo h, String key) {
        List<Pair<String, String>> a = h.getAttributes();
        if (a != null) for (Pair<String, String> p : a) if (key.equalsIgnoreCase(p.first)) return p.second == null ? "" : p.second.toLowerCase(Locale.ROOT);
        return "";
    }

    private static Kind kind(ViewNode n) {
        String[] hints = n.getAutofillHints();
        if (hints != null) for (String h : hints) {
            String x = h.toLowerCase(Locale.ROOT);
            if (x.contains("password")) return Kind.PASSWORD;
            if (x.contains("username") || x.contains("email")) return Kind.USER;
        }
        int t = n.getInputType(), cls = t & InputType.TYPE_MASK_CLASS, v = t & InputType.TYPE_MASK_VARIATION;
        if (cls == InputType.TYPE_CLASS_TEXT && (v == InputType.TYPE_TEXT_VARIATION_PASSWORD || v == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
            || v == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD)) return Kind.PASSWORD;
        if (cls == InputType.TYPE_CLASS_NUMBER && v == InputType.TYPE_NUMBER_VARIATION_PASSWORD) return Kind.PASSWORD;
        HtmlInfo html = n.getHtmlInfo();
        if (html != null) {
            if (!"input".equalsIgnoreCase(html.getTag())) return Kind.OTHER;
            String type = attribute(html, "type"), auto = attribute(html, "autocomplete"), names = attribute(html, "name") + " " + attribute(html, "id");
            if (type.equals("password")) return Kind.PASSWORD;
            if (Arrays.asList("hidden", "submit", "button", "checkbox", "radio", "search", "number", "date", "file").contains(type)) return Kind.OTHER;
            if (type.equals("email") || auto.contains("username") || auto.contains("email") || userWord(names)) return Kind.USER;
            return type.isEmpty() || type.equals("text") || type.equals("tel") ? Kind.TEXT : Kind.OTHER;
        }
        if (cls == InputType.TYPE_CLASS_TEXT && (v == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS || v == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS)) return Kind.USER;
        String words = (n.getIdEntry() == null ? "" : n.getIdEntry()) + " " + (n.getHint() == null ? "" : n.getHint());
        if (passwordWord(words)) return Kind.PASSWORD;
        if (userWord(words)) return Kind.USER;
        return cls == InputType.TYPE_CLASS_TEXT || cls == 0 ? Kind.TEXT : Kind.OTHER;
    }
}
