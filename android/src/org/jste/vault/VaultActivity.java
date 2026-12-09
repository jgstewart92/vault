package org.jste.vault;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.os.CancellationSignal;
import android.os.ParcelFileDescriptor;
import android.print.PageRange;
import android.print.PrintAttributes;
import android.print.PrintDocumentAdapter;
import android.print.PrintManager;
import android.provider.DocumentsContract;
import android.text.Editable;
import android.text.InputType;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.text.Collator;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** The vault on a phone: make one or bring a vault file in, unlock, find, show, copy, edit, generate, and move the file. */
public final class VaultActivity extends Activity {
    private static final int OPEN = 1, IMPORT = 2, MERGE = 3, SAVE_COPY = 4, EXPORT = 5, CHECK_COPY = 6,
        PICK_KEYFILE = 7, PICK_MAKE_KEYFILE = 8, MAKE_KEYFILE = 9;
    private volatile String exportMaster;   // the master password given for an export, until the place is chosen
    private WebView printing;               // the recovery page while Android's print service lays it out
    /** While fingerprint unlock is on, the master password is asked instead every this many days, so it stays known
     *  (a chosen interval, not derived). */
    private static final long PRACTICE_MS = 14L * 24 * 3600 * 1000;
    private static final String[] KINDS = {"item", "login", "note", "card", "identity", "SSH key"};
    private static final String[][] CARD = {{"cardholderName", "Cardholder"}, {"brand", "Brand"}, {"number", "Number"},
        {"expMonth", "Expiry month"}, {"expYear", "Expiry year"}, {"code", "Security code"}};
    private static final String[][] IDENTITY = {{"title", "Title"}, {"firstName", "First name"}, {"middleName", "Middle name"},
        {"lastName", "Last name"}, {"username", "User"}, {"company", "Company"}, {"email", "Email"}, {"phone", "Phone"},
        {"address1", "Address"}, {"address2", "Address 2"}, {"address3", "Address 3"}, {"city", "City"}, {"state", "State"},
        {"postalCode", "Postal code"}, {"country", "Country"}, {"ssn", "SSN"}, {"passportNumber", "Passport"}, {"licenseNumber", "License"}};
    private static final List<String> SECRET = Arrays.asList("number", "code", "ssn", "passportNumber", "licenseNumber");
    private static final byte[] MAGIC = {'v', 'a', 'u', 'l', 't', 'v'};   // a vault file of any format: which ones open is the core's to say

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final ExecutorService work = Executors.newSingleThreadExecutor();
    private FrameLayout root;
    private TextView status;
    private String screen = "";
    private String filter, query = "";
    private String shownId, master, shownFolder = "";
    private String note;   // said once the list has loaded (the count would cover it)
    private int noteColor;
    private JSONObject editing;
    private final Map<String, EditText> inputs = new LinkedHashMap<>();
    private Runnable ticker;
    private Items items;
    private int vaultFormat;
    private boolean hasKeyfile;
    private String keyfileLabel = "";
    private TextView keyfileNote;
    private TextView pqBadge;

    private interface Done { void with(JSONObject reply); }
    private interface Got { void with(String text); }

    @Override protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        Native.open(this);
        Native.secure(this);
        blank(new File(getCacheDir(), "export.json"));   // a plain-text export a kill left behind mid-way
        blank(keyfileTmp());                             // a keyfile copy a kill left behind mid-way
        root = new FrameLayout(this);
        root.setBackgroundColor(Ui.BACKGROUND);
        Ui.clearOfBars(root);
        setContentView(root);
        route();
    }

    @Override protected void onResume() {
        super.onResume();
        Native.secure(this);
        boolean open = screen.equals("main") || screen.equals("item") || screen.equals("edit") || screen.equals("generator") || screen.equals("audit");
        if (open && !Native.unlocked()) showLocked("Locked after 15 minutes without use.");
        else if (screen.equals("locked") && Native.unlocked()) showMain();   // unlocked meanwhile, from an autofill entry
        else if (screen.equals("main")) load();   // autofill may have saved a login meanwhile
    }

    @Override protected void onDestroy() {
        stopTicker();
        blank(keyfileTmp());
        work.shutdown();
        super.onDestroy();
    }

    @Override public void onBackPressed() {
        switch (screen) {
            case "item": case "generator": case "audit": showMain(); break;
            case "edit":
                String id = editing == null ? "" : s(editing, "id");
                if (id.isEmpty()) showMain(); else showItem(id, null);
                break;
            case "make": showStart(); break;
            case "selftest": route(); break;   /* back to the start, the lock or the vault, as it is */
            default: super.onBackPressed();
        }
    }

    // ---- plumbing ----

    /** Work off the UI thread (the key derivation takes seconds), the result back on it. */
    private void off(Callable<JSONObject> job, Done done) {
        work.execute(() -> {
            JSONObject r;
            try { r = job.call(); } catch (Exception e) { r = Native.failure(e.getMessage()); }
            final JSONObject reply = r;
            ui.post(() -> { if (!isFinishing()) done.with(reply); });
        });
    }

    private static JSONObject done(String message) {
        JSONObject j = new JSONObject();
        try { j.put("ok", true); j.put("message", message); } catch (JSONException e) { /* cannot happen */ }
        return j;
    }

    private int dp(float v) { return Ui.dp(this, v); }

    private static String s(JSONObject o, String key) { return o == null || o.isNull(key) ? "" : o.optString(key); }

    private File keyfileTmp() { return new File(getCacheDir(), "keyfile.tmp"); }

    private void clearKeyfile() {
        blank(keyfileTmp());
        keyfileLabel = "";
        if (keyfileNote != null) {
            keyfileNote.setText(screen.equals("make") ? "Keyfile: none (optional, 256-bit second factor)" : "Keyfile: none (optional)");
            keyfileNote.setTextColor(Ui.SECONDARY);
        }
    }

    private static String shortName(Uri uri) {
        String seg = uri == null ? null : uri.getLastPathSegment();
        if (seg == null || seg.isEmpty()) return "keyfile";
        int cut = Math.max(seg.lastIndexOf('/'), seg.lastIndexOf(':'));
        String out = cut >= 0 && cut + 1 < seg.length() ? seg.substring(cut + 1) : seg;
        return out.isEmpty() ? "keyfile" : out;
    }

    private void show(String name, View content) {
        stopTicker();
        if (!name.equals("make")) oneStop(null, null);   // a made password goes with its screen (row 17)
        if (!name.equals("locked") && !name.equals("make")) { blank(keyfileTmp()); keyfileLabel = ""; keyfileNote = null; }
        if (!name.equals("main")) pqBadge = null;
        screen = name;
        root.removeAllViews();
        root.addView(content, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
    }

    private ScrollView scroll(View v) {
        ScrollView s = new ScrollView(this);
        s.setOverScrollMode(View.OVER_SCROLL_NEVER);
        s.setFillViewport(true);
        s.addView(v);
        return s;
    }

    /** A scrollable screen above Vault's built-in secure keyboard docked at the bottom. */
    private LinearLayout dock(View content, SecureKeyboard kb) {
        LinearLayout host = Ui.column(this, 0);
        host.addView(content, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        host.addView(kb, Ui.wide());
        return host;
    }

    private TextView statusLine() {
        status = Ui.text(this, "", 14, Ui.SECONDARY);
        status.setPadding(0, dp(10), 0, 0);
        return status;
    }

    private void say(String text, int color) {
        if (status == null) return;
        status.setText(text);
        status.setTextColor(color);
    }

    /** A reply that failed: locked goes to the lock screen, anything else is said. */
    private boolean failed(JSONObject r) {
        if (r.optBoolean("ok")) return false;
        String e = s(r, "error");
        if (e.equals("locked")) showLocked(null); else say(e, Ui.ERROR);
        return true;
    }

    private void dialog(AlertDialog.Builder b) {
        AlertDialog d = b.create();
        Native.quiet(this, d);
        d.show();
    }

    private void confirm(String title, String message, String yes, Runnable then) {
        dialog(new AlertDialog.Builder(this).setTitle(title).setMessage(message)
            .setPositiveButton(yes, (x, y) -> then.run()).setNegativeButton("Cancel", null));
    }

    /** An export brought in. A Bitwarden export protected by a file password asks for it, again after a wrong one; the
        file's bytes are wiped once it is imported, refused or given up. */
    private void importFrom(Uri uri, byte[] got, String password) {
        final byte[][] data = {got};
        off(() -> {
            if (data[0] == null) data[0] = read(uri, 64 << 20);
            String[] r = Native.importExport(data[0], password);
            JSONObject j = r[0].equals("ok") ? done(r[1]) : Native.failure(r[1]);
            if (r[0].equals("ask")) j.put("ask", true);
            return j;
        }, r -> {
            if (r.optBoolean("ask") && data[0] != null) {
                say(s(r, "error"), Ui.SECONDARY);
                askFilePassword(s(r, "error"), p -> { say("Opening the export (a few seconds)…", Ui.SECONDARY); importFrom(uri, data[0], p); },
                                () -> { Arrays.fill(data[0], (byte) 0); say("Nothing was imported.", Ui.SECONDARY); });
                return;
            }
            if (data[0] != null) Arrays.fill(data[0], (byte) 0);
            if (failed(r)) return;
            String m = s(r, "message");
            showMain(m + (m.endsWith(".") ? " " : ". ") + (password == null ? "Delete the export file now: it is not encrypted."
                : "Delete the export file now: it holds every password behind its file password alone."), Ui.SUCCESS);
        });
    }

    /** The file password of a Bitwarden export protected by one (chosen in Bitwarden when it was exported); why says
        why it is asked: none yet, or a wrong one. */
    private void askFilePassword(String why, Got then, Runnable gaveUp) {
        EditText pw = Ui.field(this, "File password", Ui.PASSWORD);
        AlertDialog d = new AlertDialog.Builder(this).setTitle("File password of the export").setMessage(why).setView(fieldBox(pw))
            .setPositiveButton("Import", (x, y) -> then.with(pw.getText().toString()))
            .setNegativeButton("Cancel", (x, y) -> gaveUp.run()).setOnCancelListener(x -> gaveUp.run()).create();
        Native.quiet(this, d);
        if (d.getWindow() != null) d.getWindow().setSoftInputMode(SecureKeyboard.enabled(this)
            ? WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN : WindowManager.LayoutParams.SOFT_INPUT_STATE_VISIBLE);
        d.show();
        pw.requestFocus();
    }

    private void askPassword(String title, Got then) {
        EditText pw = Ui.field(this, "Master password", Ui.PASSWORD);
        AlertDialog d = new AlertDialog.Builder(this).setTitle(title).setView(fieldBox(pw))
            .setPositiveButton("OK", (x, y) -> then.with(pw.getText().toString())).setNegativeButton("Cancel", null).create();
        Native.quiet(this, d);
        if (d.getWindow() != null) d.getWindow().setSoftInputMode(SecureKeyboard.enabled(this)
            ? WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN : WindowManager.LayoutParams.SOFT_INPUT_STATE_VISIBLE);
        d.show();
        pw.requestFocus();
    }

    /** A dialog's one field, under the line said on a device with no keyboard app, with Vault's secure keyboard below. */
    private LinearLayout fieldBox(EditText field) {
        LinearLayout box = Ui.column(this, 0);
        box.setPadding(dp(12), dp(8), dp(12), 0);
        box.addView(Ui.keyboardLine(this));
        box.addView(field);
        boolean code = (field.getInputType() & InputType.TYPE_MASK_VARIATION) == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD;
        SecureKeyboard kb = new SecureKeyboard(this, true);
        kb.bind(field, code, null, null);
        box.addView(kb, Ui.gap(this, 8));
        return box;
    }

    // ---- screens: no vault, a new vault, locked ----

    private void route() {
        off(() -> Native.call("status"), r -> {
            if (!r.optBoolean("exists")) showStart();
            else if (!r.optBoolean("unlocked")) showLocked(null);
            else {
                vaultFormat = r.optInt("format", 0);
                hasCode = r.optBoolean("hasCode");
                hasKeyfile = r.optBoolean("hasKeyfile");
                showMain();
            }
        });
    }

    private void showStart() {
        LinearLayout c = Ui.column(this, 16);
        c.addView(Ui.title(this, "Vault"));
        c.addView(Ui.text(this, "No vault on this phone yet.", 16, Ui.TEXT));
        c.addView(Ui.button(this, "Make a new vault", v -> showMake()), Ui.gap(this, 16));
        c.addView(Ui.button(this, "Open a vault file", v -> pick(OPEN)), Ui.gap(this, 8));
        c.addView(Ui.text(this, "A vault file is passwords.vault from the desktop vault or another phone, brought here by cable, "
            + "memory card or USB stick. This app has no internet permission: what it holds cannot leave the phone through it.",
            14, Ui.SECONDARY), Ui.gap(this, 16));
        c.addView(statusLine());
        c.addView(Ui.button(this, "Self-test (a report to send)", v -> showSelftest()), Ui.gap(this, 24));   /* before a vault is trusted */
        show("start", scroll(c));
    }

    /** The first setup's "Make one for me": MakeOne holds it; no clipboard on this screen. */
    private final MakeOne one = new MakeOne();
    private Runnable oneTick;

    /** A field as MakeOne sees it; emptied by writing over what it held first, then clearing. */
    private static MakeOne.Box box(EditText e) {
        return new MakeOne.Box() {
            public CharSequence get() { return e.getText(); }
            public void set(CharSequence s) {
                Editable t = e.getText();
                if (s.length() == 0) { char[] blank = new char[t.length()]; Arrays.fill(blank, ' '); t.replace(0, t.length(), new String(blank)); t.clear(); }
                else e.setText(s);
            }
        };
    }

    private void oneStop(EditText a, EditText b) {
        if (oneTick != null) ui.removeCallbacks(oneTick);
        oneTick = null;
        one.forget(a == null ? null : box(a), b == null ? null : box(b), false);
    }

    /** The time ran out: nothing on the screen but Resume, which makes a new one. */
    private void showResume() {
        LinearLayout c = Ui.column(this, 16);
        c.addView(Ui.button(this, "Resume", v -> showMake(true)), Ui.gap(this, 48));
        show("make-resume", c);
    }

    private void showMake() { showMake(false); }

    private void showMake(boolean makeOne) {
        oneStop(null, null);
        LinearLayout c = Ui.column(this, 16);
        c.addView(Ui.title(this, "A new vault"));
        c.addView(Ui.text(this, "Its master password is the way in: at least 12 characters. Once it is made, a recovery code (Menu) "
            + "can be a second way in for a forgotten one.", 15, Ui.SECONDARY));
        EditText a = Ui.field(this, "Master password", Ui.PASSWORD), b = Ui.field(this, "Again", Ui.PASSWORD);
        c.addView(Ui.keyboardLine(this), Ui.gap(this, 16));
        c.addView(a, Ui.gap(this, 16));
        c.addView(b, Ui.gap(this, 8));
        Button make = Ui.button(this, "Make one for me", null), kind = Ui.button(this, "20 characters instead", null),
               use = Ui.button(this, "Use this password", null);
        TextView made = Ui.mono(this, "", 22, Ui.TEXT), said = Ui.text(this, "", 14, Ui.SECONDARY),
                 remind = Ui.text(this, "Write it down or keep it in another password manager now: it is the only way in besides "
                     + "the recovery code.", 15, Ui.WARNING);
        made.setTextIsSelectable(false);
        Runnable shown = () -> {
            boolean has = one.has();
            made.setText(has ? one.shown() : "");
            said.setText(has ? one.said : "");
            for (View x : new View[] {made, said, remind, use}) x.setVisibility(has ? View.VISIBLE : View.GONE);
            make.setText(has ? "Another" : "Make one for me");
            kind.setText(one.characters ? "8 words instead" : "20 characters instead");
        };
        Runnable fresh = () -> {
            if (!one.make(chars -> {
                JSONObject r = Native.call("suggest", "characters", chars);
                return r.optBoolean("ok") ? new String[] {s(r, "password"), s(r, "said")} : null;
            }, SystemClock.elapsedRealtime(), box(a), box(b))) say("No password could be made: type one of your own.", Ui.ERROR);
            shown.run();
            if (oneTick != null) ui.removeCallbacks(oneTick);
            oneTick = new Runnable() {   // elapsedRealtime counts sleep: a phone left asleep with it shown wipes it on waking
                public void run() {
                    if (one.tick(SystemClock.elapsedRealtime(), box(a), box(b))) { made.setText(""); oneTick = null; showResume(); }
                    else if (one.has()) ui.postDelayed(this, 1000);
                }
            };
            ui.postDelayed(oneTick, 1000);
        };
        make.setOnClickListener(v -> fresh.run());
        kind.setOnClickListener(v -> { one.characters = !one.characters; fresh.run(); });
        use.setOnClickListener(v -> one.use(box(a), box(b)));   // the two fields only: Make below makes the vault
        c.addView(make, Ui.gap(this, 12));
        c.addView(kind, Ui.gap(this, 8));
        c.addView(made, Ui.gap(this, 12));
        c.addView(said, Ui.gap(this, 4));
        c.addView(remind, Ui.gap(this, 8));
        c.addView(use, Ui.gap(this, 8));
        shown.run();
        blank(keyfileTmp());
        keyfileLabel = "";
        keyfileNote = Ui.text(this, "Keyfile: none (optional, 256-bit second factor)", 13, Ui.SECONDARY);
        c.addView(keyfileNote, Ui.gap(this, 10));
        LinearLayout kfRow = Ui.row(this);
        kfRow.addView(Ui.button(this, "Attach keyfile", v -> pick(PICK_MAKE_KEYFILE)));
        kfRow.addView(Ui.button(this, "Clear", v -> clearKeyfile()), Ui.beside(this));
        c.addView(kfRow, Ui.gap(this, 6));
        Button go = Ui.button(this, "Make", null);
        go.setOnClickListener(v -> {
            String p = a.getText().toString(), q = b.getText().toString();
            if (p.isEmpty()) { say("Type a master password.", Ui.ERROR); return; }
            if (!p.equals(q)) { say("The two do not match.", Ui.ERROR); return; }
            oneStop(a, b);
            made.setText("");
            a.setText("");
            b.setText("");
            go.setEnabled(false);
            say("Making the vault (a few seconds)…", Ui.SECONDARY);
            final String kfPath = keyfileTmp().exists() ? keyfileTmp().getPath() : null;
            off(() -> Native.call("create", "password", p, "keyfile", kfPath), r -> {
                go.setEnabled(true);
                if (r.optBoolean("ok")) {
                    blank(keyfileTmp());
                    vaultFormat = 4;
                    hasKeyfile = kfPath != null;
                    showSetupCopy();
                } else say(s(r, "error"), Ui.ERROR);
            });
        });
        c.addView(go, Ui.gap(this, 12));
        c.addView(statusLine());
        SecureKeyboard kb = new SecureKeyboard(this, false);
        kb.bind(a, false, "Next", b::requestFocus);
        kb.bind(b, false, "Make", go::performClick);
        show("make", dock(scroll(c), kb));
        a.requestFocus();
        if (makeOne) fresh.run();
    }

    /** Setup's last step: a copy elsewhere offered at once; not now is fine (the banner says when one is due). */
    private void showSetupCopy() {
        LinearLayout c = Ui.column(this, 16);
        c.addView(Ui.title(this, "One more step: a copy elsewhere"));
        c.addView(Ui.text(this, "A copy away from this phone keeps the vault when the phone is lost or broken: a computer, a cloud "
            + "drive, an SD card. It opens with the same master password.", 15, Ui.SECONDARY));
        Button now = Ui.button(this, "Save a copy now", null), later = Ui.button(this, "Not now", null);
        now.setOnClickListener(v -> create(SAVE_COPY, "passwords.vault", "application/octet-stream"));
        later.setOnClickListener(v -> showMain("Not now: Menu, then Save a copy elsewhere, makes one later.", Ui.SECONDARY));
        c.addView(now, Ui.gap(this, 16));
        c.addView(later, Ui.gap(this, 8));
        c.addView(statusLine());
        show("setup-copy", scroll(c));
    }

    private void showLocked(String note) {
        master = null;
        dropPrint();
        Clip.clearNow(this);
        blank(keyfileTmp());
        keyfileLabel = "";
        LinearLayout c = Ui.column(this, 16);
        c.addView(Ui.title(this, "Vault is locked"));
        EditText pw = Ui.field(this, "Master password", Ui.PASSWORD);
        pw.setImeOptions(EditorInfo.IME_ACTION_GO);
        Button go = Ui.button(this, "Unlock", null);
        Runnable unlock = () -> {
            String p = pw.getText().toString();
            if (p.isEmpty()) return;
            pw.setText("");
            go.setEnabled(false);
            say("Opening…", Ui.SECONDARY);
            final String kfPath = keyfileTmp().exists() ? keyfileTmp().getPath() : null;
            off(() -> Native.call("unlock", "password", p, "keyfile", kfPath), r -> {
                go.setEnabled(true);
                if (!r.optBoolean("ok")) { say(s(r, "error"), Ui.ERROR); pw.requestFocus(); return; }
                blank(keyfileTmp());
                getSharedPreferences("vault", 0).edit().putLong("practiced", System.currentTimeMillis()).apply();
                vaultFormat = r.optInt("format", 0);
                hasCode = r.optBoolean("hasCode");
                hasKeyfile = r.optBoolean("hasKeyfile");
                afterUnlock(r, null);
            });
        };
        go.setOnClickListener(v -> unlock.run());
        pw.setOnEditorActionListener((v, id, e) -> { unlock.run(); return true; });
        c.addView(Ui.keyboardLine(this), Ui.gap(this, 8));
        c.addView(pw, Ui.gap(this, 8));
        keyfileNote = Ui.text(this, "Keyfile: none (optional)", 13, Ui.SECONDARY);
        c.addView(keyfileNote, Ui.gap(this, 8));
        LinearLayout kfRow = Ui.row(this);
        kfRow.addView(Ui.button(this, "Attach keyfile", v -> pick(PICK_KEYFILE)));
        kfRow.addView(Ui.button(this, "Clear", v -> clearKeyfile()), Ui.beside(this));
        c.addView(kfRow, Ui.gap(this, 6));
        c.addView(go, Ui.gap(this, 12));
        boolean finger = Bio.on(this) && Bio.can(this);
        boolean practice = finger && practiceDue();
        if (finger) c.addView(Ui.button(this, "Unlock with fingerprint", v -> fingerprint()), Ui.gap(this, 8));
        if (practice) c.addView(Ui.text(this, "Practice: unlock with the master password this time. While fingerprint unlock is on, "
            + "Vault asks for it every 14 days, so it stays known.", 14, Ui.WARNING), Ui.gap(this, 8));
        c.addView(statusLine());
        if (note != null) say(note, Ui.SECONDARY);
        c.addView(Ui.button(this, "Forgot it? Open with the recovery code", v -> recover()), Ui.gap(this, 24));
        c.addView(Ui.button(this, "Self-test (a report to send)", v -> showSelftest()), Ui.gap(this, 8));
        c.addView(Ui.text(this, Native.file(this).getPath(), 12, Ui.SECONDARY), Ui.gap(this, 24));
        SecureKeyboard kb = new SecureKeyboard(this, false);
        kb.bind(pw, false, "Unlock", unlock);
        show("locked", dock(scroll(c), kb));
        // What the open vault left in Java strings (the master password typed, a password shown): Java cannot wipe them,
        // so they are collected now, the old screen gone, not when memory runs short.
        c.post(() -> Runtime.getRuntime().gc());
        pw.requestFocus();
        if (finger && !practice) fingerprint();
    }

    private boolean practiceDue() {
        return System.currentTimeMillis() - getSharedPreferences("vault", 0).getLong("practiced", 0) > PRACTICE_MS;
    }

    /** Opened: what opening had to do is said; else, when a copy elsewhere is due, that; and a practice skipped. */
    private void afterUnlock(JSONObject r, String skipped) {
        if (r.has("note")) { showMain(s(r, "note"), Ui.WARNING); return; }
        if (skipped != null) { showMain(skipped, Ui.WARNING); return; }
        off(() -> Native.call("copies"), c -> showMain(c.optBoolean("due") ? "Copies: " + s(c, "said") + ". Menu, then Save a copy."
            : null, Ui.WARNING));
    }

    private void fingerprint() {
        Bio.open(this, "Unlock Vault", (hex, why) -> {
            if (hex == null) {
                if (!Bio.on(this)) showLocked("Fingerprint: " + why);   // turned off: the lock screen without its button
                else if (!Bio.CANCELLED.equals(why)) say("Fingerprint: " + why, Ui.SECONDARY);
                return;
            }
            say("Opening…", Ui.SECONDARY);
            off(() -> Native.call("unlock", "key", hex), r -> {
                if (r.optBoolean("ok")) {
                    vaultFormat = r.optInt("format", 0);
                    hasCode = r.optBoolean("hasCode");
                    hasKeyfile = r.optBoolean("hasKeyfile");
                    afterUnlock(r, practiceDue() ? "The master password was not practiced: if it is not remembered, change it now "
                        + "(menu), while the fingerprint still opens the vault." : null);
                    return;
                }
                Bio.forget(this);   // the master password changed since: the kept key is no use
                showLocked("Fingerprint unlock was turned off: the master password changed. Unlock with it, then turn "
                    + "fingerprint unlock on again (menu).");
            });
        });
    }

    /** Fingerprint unlock on (the master password first, then the fingerprint that seals the key) or off. */
    private void fingerprintSwitch() {
        if (Bio.on(this)) { Bio.forget(this); say("Fingerprint unlock is off.", Ui.SECONDARY); return; }
        EditText pw = Ui.field(this, "Master password", Ui.PASSWORD);
        dialog(new AlertDialog.Builder(this).setTitle("Master password, to turn on fingerprint unlock").setView(fieldBox(pw))
            .setPositiveButton("OK", (d, w) -> {
                String p = pw.getText().toString();
                say("Checking (a few seconds)…", Ui.SECONDARY);
                off(() -> {
                    JSONObject v = Native.call("verify", "master", p);
                    if (!v.optBoolean("ok")) return v;
                    return v.optBoolean("right") ? Native.call("key") : Native.failure("Wrong master password");
                }, r -> {
                    if (failed(r)) return;
                    Bio.keep(this, s(r, "key"), why -> {
                        if (why == null) getSharedPreferences("vault", 0).edit().putLong("practiced", System.currentTimeMillis()).apply();
                        if (why == null) say("Fingerprint unlock is on: the vault's key is kept on this phone, opened only by "
                            + "your fingerprint (never in a backup).", Ui.SUCCESS);
                        else say(Bio.CANCELLED.equals(why) ? "Fingerprint unlock is not on." : "Fingerprint unlock is not on: " + why,
                            Bio.CANCELLED.equals(why) ? Ui.SECONDARY : Ui.ERROR);
                    });
                });
            }).setNegativeButton("Cancel", null));
    }

    // ---- the list ----

    private final Runnable reload = this::load;

    private void showMain() { showMain(null, 0); }

    /** The list; a message stays under it until the next move (a reload after the file picker keeps it). */
    private void showMain(String message, int color) {
        note = message;
        noteColor = color;
        master = null;
        shownId = null;
        editing = null;
        LinearLayout c = Ui.column(this, 8);
        LinearLayout top = Ui.row(this);
        EditText search = Ui.field(this, "Search", Ui.PLAIN);
        search.setText(query);
        top.addView(search, Ui.fill());
        top.addView(Ui.button(this, "Menu", v -> menu()), Ui.beside(this));
        c.addView(top);
        LinearLayout meta = Ui.row(this);
        pqBadge = Ui.text(this, "", 12, Ui.SECONDARY);
        Ui.ellipsize(pqBadge);
        updateBadge();
        meta.addView(pqBadge, Ui.fill());
        meta.addView(Ui.button(this, "Health", v -> showAudit()), Ui.beside(this));
        c.addView(meta, Ui.gap(this, 6));
        HorizontalScrollView strip = new HorizontalScrollView(this);
        strip.setHorizontalScrollBarEnabled(false);
        strip.setOverScrollMode(View.OVER_SCROLL_NEVER);
        LinearLayout chips = Ui.row(this);
        String[][] kinds = {{"All", null}, {"Favorites", "favorites"}, {"Logins", "logins"}, {"Notes", "notes"},
            {"Cards", "cards"}, {"Identities", "identities"}, {"Trash", "trash"}};
        for (String[] k : kinds) {
            Button b = Ui.button(this, k[0], v -> { filter = k[1]; showMain(); });
            boolean on = filter == null ? k[1] == null : filter.equals(k[1]);
            if (on) { b.setTextColor(Ui.FOCUS); b.setTypeface(Typeface.DEFAULT_BOLD); }   // colour and weight: never colour alone
            chips.addView(b, Ui.beside(this));
        }
        strip.addView(chips);
        c.addView(strip, Ui.gap(this, 8));
        ListView list = new ListView(this);
        list.setDivider(new ColorDrawable(Ui.SEPARATOR));
        list.setDividerHeight(1);
        list.setOverScrollMode(View.OVER_SCROLL_NEVER);
        list.setSelector(new ColorDrawable(0));
        items = new Items();
        list.setAdapter(items);
        list.setOnItemClickListener((p, v, position, id) -> showItem(s(items.rows.get(position), "id"), null));
        c.addView(list, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        c.addView(statusLine());
        search.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence t, int a, int b, int d) {}
            @Override public void onTextChanged(CharSequence t, int a, int b, int d) {}
            @Override public void afterTextChanged(Editable t) {
                query = t.toString();
                note = null;
                ui.removeCallbacks(reload);
                ui.postDelayed(reload, 150);
            }
        });
        show("main", c);
        if (vaultFormat == 0) off(() -> Native.call("status"), r -> {
            if (r.optBoolean("ok") && r.optBoolean("unlocked")) {
                vaultFormat = r.optInt("format", 0);
                hasCode = r.optBoolean("hasCode");
                hasKeyfile = r.optBoolean("hasKeyfile");
                updateBadge();
            }
        });
        load();
    }

    private void updateBadge() {
        if (pqBadge == null) return;
        String kf = hasKeyfile ? " · Keyfile" : "";
        if (vaultFormat >= 4 && hasCode) {
            pqBadge.setText("● Format " + vaultFormat + " · PQ recovery" + kf);
            pqBadge.setTextColor(Ui.SUCCESS);
        } else if (vaultFormat >= 4) {
            pqBadge.setText("○ Format " + vaultFormat + " · No recovery code" + kf);
            pqBadge.setTextColor(Ui.SECONDARY);
        } else if (vaultFormat > 0) {
            pqBadge.setText("▲ Legacy format " + vaultFormat + kf);
            pqBadge.setTextColor(Ui.WARNING);
        } else {
            pqBadge.setText("○ Vault open" + kf);
            pqBadge.setTextColor(Ui.SECONDARY);
        }
    }

    private void load() {
        final String q = query, f = filter;
        off(() -> Native.call("list", "filter", f, "query", q), r -> {
            if (!screen.equals("main") || failed(r)) return;
            List<JSONObject> rows = new ArrayList<>();
            JSONArray a = r.optJSONArray("items");
            for (int i = 0; a != null && i < a.length(); i++) rows.add(a.optJSONObject(i));
            Collator order = Collator.getInstance();
            order.setStrength(Collator.SECONDARY);
            Collections.sort(rows, (x, y) -> {
                int n = order.compare(s(x, "name"), s(y, "name"));
                return n != 0 ? n : order.compare(s(x, "username"), s(y, "username"));
            });
            items.rows = rows;
            items.notifyDataSetChanged();
            if (note != null) say(note, noteColor);
            else if (rows.isEmpty()) say(q.isEmpty() ? "Nothing here yet: Menu › New login, or Menu › Import." : "No item holds every word searched.", Ui.SECONDARY);
            else say(rows.size() + (rows.size() == 1 ? " item" : " items"), Ui.SECONDARY);
        });
    }

    private final class Items extends BaseAdapter {
        List<JSONObject> rows = new ArrayList<>();
        @Override public int getCount() { return rows.size(); }
        @Override public Object getItem(int i) { return rows.get(i); }
        @Override public long getItemId(int i) { return i; }
        @Override public View getView(int i, View old, ViewGroup parent) {
            LinearLayout v;
            TextView name, sub;
            if (old instanceof LinearLayout) {
                v = (LinearLayout) old;
                name = (TextView) v.getChildAt(0);
                sub = (TextView) v.getChildAt(1);
            } else {
                v = Ui.column(VaultActivity.this, 0);
                v.setPadding(dp(8), dp(10), dp(8), dp(10));
                name = Ui.text(VaultActivity.this, "", 16, Ui.TEXT);
                sub = Ui.text(VaultActivity.this, "", 13, Ui.SECONDARY);
                Ui.ellipsize(name);
                Ui.ellipsize(sub);
                v.addView(name);
                v.addView(sub);
            }
            JSONObject r = rows.get(i);
            name.setText(s(r, "name") + (r.optBoolean("favorite") ? "  ★" : ""));
            String user = s(r, "username");
            sub.setText(user.isEmpty() ? KINDS[Math.max(0, Math.min(r.optInt("type"), KINDS.length - 1))] : user);
            return v;
        }
    }

    private void menu() {
        List<String> names = new ArrayList<>();
        List<Runnable> actions = new ArrayList<>();
        String[] kinds = {"New login", "New note", "New card", "New identity"};
        for (int i = 0; i < kinds.length; i++) { int type = i + 1; names.add(kinds[i]); actions.add(() -> showEdit(null, type)); }
        names.add("Password generator"); actions.add(this::showGenerator);
        names.add("Password health audit"); actions.add(this::showAudit);
        names.add("Make a 256-bit keyfile"); actions.add(() -> create(MAKE_KEYFILE, "vault.key", "application/octet-stream"));
        names.add("Import from Bitwarden or another manager"); actions.add(() -> pick(IMPORT));
        names.add("Bring in another vault file (merge)"); actions.add(() -> pick(MERGE));
        names.add("Save a copy elsewhere (a computer, a cloud drive, an SD card)");
        actions.add(() -> create(SAVE_COPY, "passwords.vault", "application/octet-stream"));
        names.add("Check a copy you kept (nothing is written to it)"); actions.add(() -> pick(CHECK_COPY));
        names.add("Export, not encrypted"); actions.add(() -> confirm("Export everything, not encrypted?", "The file will hold every "
            + "password as plain text. Keep it only as long as needed, then delete it.", "Export",
            () -> askPassword("Export: the master password first", p -> off(() -> Native.call("verify", "master", p), r -> {
                if (!r.optBoolean("right")) { say("Wrong master password: nothing exported.", Ui.ERROR); return; }
                exportMaster = p;   // asked again by the export itself, then dropped
                create(EXPORT, "vault-export.json", "application/json");
            }))));
        names.add("Change the master password"); actions.add(this::changePassword);
        names.add(hasCode ? "Recovery code: set (tap for a new one)" : "Recovery code: none (tap to make one)"); actions.add(this::makeCode);
        if (Bio.can(this)) {
            names.add(Bio.on(this) ? "Fingerprint unlock: on (tap to turn off)" : "Fingerprint unlock: off (tap to turn on)");
            actions.add(this::fingerprintSwitch);
        }
        names.add(SecureKeyboard.enabled(this) ? "Keyboard: Vault secure (tap for system default)" : "Keyboard: System default (tap for Vault secure)");
        actions.add(() -> {
            boolean next = !SecureKeyboard.enabled(this);
            SecureKeyboard.setEnabled(this, next);
            say(next ? "Vault secure keyboard is on for secret fields."
                : "System default keyboard is on (tap Use Vault keyboard on any secret field to switch back).", Ui.SECONDARY);
        });
        names.add(Native.screenshots(this) ? "Screenshots: allowed (tap to forbid)" : "Screenshots: forbidden (tap to allow)");
        actions.add(() -> {
            getSharedPreferences("vault", 0).edit().putBoolean("screenshots", !Native.screenshots(this)).apply();
            Native.secure(this);
            say(Native.screenshots(this) ? "Screenshots allowed." : "Screenshots forbidden.", Ui.SECONDARY);
        });
        names.add("Check the vault file"); actions.add(() -> off(() -> Native.call("check"), r -> dialog(new AlertDialog.Builder(this)
            .setTitle("The vault file").setMessage(s(r, "report").isEmpty() ? s(r, "error") : s(r, "report")).setPositiveButton("OK", null))));
        names.add("Self-test (a report to send)"); actions.add(this::showSelftest);
        names.add("Lock"); actions.add(() -> { Clip.clearNow(this); off(() -> Native.call("lock"), r -> showLocked(null)); });
        dialog(new AlertDialog.Builder(this).setItems(names.toArray(new String[0]), (d, which) -> actions.get(which).run()));
    }

    // ---- offline password health audit (zero passwords shown or logged) ----

    private void showAudit() {
        LinearLayout c = Ui.column(this, 16);
        c.addView(Ui.title(this, "Password health"));
        TextView head = Ui.text(this, "Checking logins offline…", 15, Ui.SECONDARY);
        c.addView(head, Ui.gap(this, 4));
        LinearLayout list = Ui.column(this, 0);
        c.addView(list, Ui.gap(this, 10));
        LinearLayout actions = Ui.row(this);
        actions.addView(Ui.button(this, "Refresh", v -> showAudit()));
        actions.addView(Ui.button(this, "Close", v -> showMain()), Ui.beside(this));
        c.addView(actions, Ui.gap(this, 16));
        c.addView(statusLine());
        show("audit", scroll(c));
        off(() -> Native.call("audit"), r -> {
            if (!screen.equals("audit") || failed(r)) return;
            JSONObject a = r.optJSONObject("audit");
            if (a == null) { head.setText("Audit unavailable."); head.setTextColor(Ui.ERROR); return; }
            int logins = a.optInt("logins"), flagged = a.optInt("flagged"), leaked = a.optInt("leaked"),
                reused = a.optInt("reused"), weak = a.optInt("weak");
            if (logins == 0) {
                head.setText("○ No active logins with passwords yet.");
                head.setTextColor(Ui.SECONDARY);
            } else if (flagged == 0) {
                head.setText("● All " + logins + (logins == 1 ? " login looks strong." : " logins look strong."));
                head.setTextColor(Ui.SUCCESS);
            } else {
                head.setText((leaked > 0 ? "■ " : "▲ ") + flagged + " of " + logins + " logins need attention ("
                    + leaked + " leaked, " + reused + " reused, " + weak + " weak). Tap any item to update it.");
                head.setTextColor(leaked > 0 ? Ui.ERROR : Ui.WARNING);
            }
            list.removeAllViews();
            JSONArray f = a.optJSONArray("issues");
            for (int i = 0; f != null && i < f.length(); i++) {
                JSONObject it = f.optJSONObject(i);
                if (it == null) continue;
                String id = s(it, "id"), nm = s(it, "name"), user = s(it, "username");
                boolean isLeaked = it.optBoolean("leaked"), isReused = it.optBoolean("reused"),
                    isShort = it.optBoolean("short"), isRun = it.optBoolean("run");
                int rc = it.optInt("reuseCount", 1);
                StringBuilder tags = new StringBuilder();
                if (isLeaked) tags.append("■ LEAKED");
                if (isReused) tags.append(tags.length() > 0 ? "  " : "").append("▲ REUSED (").append(rc).append("×)");
                if (isShort) tags.append(tags.length() > 0 ? "  " : "").append("▲ SHORT");
                if (isRun) tags.append(tags.length() > 0 ? "  " : "").append("▲ RUN");
                LinearLayout row = Ui.column(this, 8);
                row.setBackground(Ui.box(this, Ui.SURFACE, isLeaked ? Ui.ERROR : Ui.BOUNDARY, 1));
                TextView title = Ui.text(this, nm.isEmpty() ? "(unnamed)" : nm, 16, Ui.TEXT);
                title.setTypeface(Typeface.DEFAULT_BOLD);
                row.addView(title);
                if (!user.isEmpty()) row.addView(Ui.mono(this, user, 12, Ui.SECONDARY), Ui.gap(this, 2));
                row.addView(Ui.text(this, tags.toString(), 13, isLeaked ? Ui.ERROR : Ui.WARNING), Ui.gap(this, 4));
                JSONArray peers = it.optJSONArray("reusedWith");
                if (peers != null && peers.length() > 0) {
                    StringBuilder ps = new StringBuilder("Reused with: ");
                    for (int k = 0; k < peers.length(); k++) {
                        if (k > 0) ps.append(", ");
                        ps.append(peers.optString(k));
                    }
                    row.addView(Ui.text(this, ps.toString(), 12, Ui.SECONDARY), Ui.gap(this, 2));
                }
                row.setOnClickListener(v -> showItem(id, null));
                list.addView(row, Ui.gap(this, 8));
            }
            say("Checked offline against embedded top-10k leaked list and cross-login reuse.", Ui.SECONDARY);
        });
    }

    // ---- the self-test ----

    /** The self-test: the clipboard here, then the core's tests on this phone (the clipboard's result goes into its report).
     *  Copy report puts the report on the clipboard as plain text: nothing of the vault is in it. */
    private void showSelftest() {
        LinearLayout c = Ui.column(this, 16);
        c.addView(Ui.title(this, "Self-test"));
        TextView head = Ui.text(this, "Running: a few seconds…", 15, Ui.TEXT);
        c.addView(head, Ui.gap(this, 4));
        TextView body = Ui.mono(this, "", 12, Ui.SECONDARY);
        c.addView(body, Ui.gap(this, 8));
        LinearLayout actions = Ui.row(this);
        Button copy = Ui.button(this, "Copy report", null);
        copy.setEnabled(false);
        actions.addView(copy, Ui.beside(this));
        actions.addView(Ui.button(this, "Close", v -> onBackPressed()), Ui.beside(this));
        c.addView(actions, Ui.gap(this, 12));
        c.addView(statusLine());
        show("selftest", scroll(c));
        long t0 = System.nanoTime();
        String clip = Clip.selftest(this);
        JSONObject p1 = new JSONObject();
        try {
            p1.put("id", "X1").put("what", "the clipboard (Android): a copy marked sensitive, then vault's clear")
              .put("expected", "marked sensitive; cleared; what was there put back")
              .put("actual", clip == null ? "marked sensitive; cleared; what was there put back" : clip)
              .put("pass", clip == null).put("ms", (System.nanoTime() - t0) / 1000000);
        } catch (JSONException e) { /* not reached: plain values */ }
        String platform = "Android " + Build.VERSION.RELEASE + " (API " + Build.VERSION.SDK_INT + "), " + Build.MANUFACTURER + " "
            + Build.MODEL + ", " + (Build.SUPPORTED_ABIS.length > 0 ? Build.SUPPORTED_ABIS[0] : "");
        off(() -> Native.call("selftest", "platform", platform, "extra", new JSONArray().put(p1)), r -> {
            if (!screen.equals("selftest")) return;
            JSONObject t = r.optJSONObject("selftest");
            if (!r.optBoolean("ok") || t == null) { head.setText("The self-test could not run: " + s(r, "error")); head.setTextColor(Ui.ERROR); return; }
            int failed = t.optInt("failed", 1);
            head.setText("Self-test: " + t.optInt("passed") + " passed, " + failed + " failed");
            head.setTextColor(failed == 0 ? Ui.SUCCESS : Ui.ERROR);
            String report = s(t, "report");
            body.setText(report);
            copy.setEnabled(true);
            copy.setOnClickListener(v -> { Clip.copy(this, "vault self-test report", report, false); say("The report is copied: nothing of the vault is in it.", Ui.SECONDARY); });
        });
    }

    // ---- one item ----

    private void showItem(String id, String note) {
        if (!id.equals(shownId)) master = null;
        shownId = id;
        final String m = master;
        off(() -> Native.call("item", "id", id, "master", m), r -> {
            if (!r.optBoolean("ok") && s(r, "error").startsWith("reprompt")) { master = null; showItem(id, "Wrong master password."); return; }
            if (!r.optBoolean("ok")) { if (!s(r, "error").equals("locked")) showMain(); failed(r); return; }
            drawItem(r);
            if (note != null) say(note, note.startsWith("Wrong") ? Ui.ERROR : Ui.SUCCESS);
        });
    }

    private void drawItem(JSONObject r) {
        JSONObject it = r.optJSONObject("item");
        if (it == null) return;
        stopTicker();
        boolean closed = r.optBoolean("closed"), trashed = !s(it, "deletedDate").isEmpty();
        shownFolder = s(r, "folder");
        LinearLayout c = Ui.column(this, 16);
        c.addView(Ui.title(this, s(it, "name")));
        if (!shownFolder.isEmpty()) c.addView(Ui.text(this, shownFolder, 14, Ui.SECONDARY));
        if (trashed) c.addView(Ui.text(this, "In the trash", 14, Ui.WARNING));
        if (closed) {
            c.addView(Ui.text(this, "This item asks for the master password before its secrets show.", 15, Ui.WARNING), Ui.gap(this, 8));
            c.addView(Ui.button(this, "Show its secrets", v -> askPassword("Master password", p -> { master = p; showItem(shownId, null); })), Ui.gap(this, 8));
        }
        JSONObject login = it.optJSONObject("login"), card = it.optJSONObject("card"), identity = it.optJSONObject("identity"),
            ssh = it.optJSONObject("sshKey");
        if (login != null) {
            value(c, "User", s(login, "username"), false);
            value(c, "Password", s(login, "password"), true);
            JSONArray history = it.optJSONArray("passwordHistory");
            if (history != null && history.length() > 0) older(c, history);
            if (r.has("code")) code(c, r);
            JSONArray uris = login.optJSONArray("uris");
            for (int i = 0; uris != null && i < uris.length(); i++) value(c, "Address", s(uris.optJSONObject(i), "uri"), false);
            if (r.has("addressWarning")) value(c, "Warning", s(r, "addressWarning"), false);
        }
        if (card != null) for (String[] f : CARD) value(c, f[1], s(card, f[0]), SECRET.contains(f[0]));
        if (identity != null) for (String[] f : IDENTITY) value(c, f[1], s(identity, f[0]), SECRET.contains(f[0]));
        if (ssh != null) {
            value(c, "Public key", s(ssh, "publicKey"), false);
            value(c, "Private key", s(ssh, "privateKey"), true);
            value(c, "Fingerprint", s(ssh, "keyFingerprint"), false);
        }
        value(c, "Notes", s(it, "notes"), false);
        JSONArray fields = it.optJSONArray("fields");
        for (int i = 0; fields != null && i < fields.length(); i++) {
            JSONObject f = fields.optJSONObject(i);
            int type = f == null ? 0 : f.optInt("type");
            if (f != null && type != 3) value(c, s(f, "name"), type == 2 ? (f.optBoolean("value") ? "yes" : "no") : s(f, "value"), type == 1);
        }
        LinearLayout actions = Ui.row(this);
        if (trashed) {
            actions.addView(Ui.button(this, "Restore", v -> act("restore")));
            actions.addView(Ui.button(this, "Delete forever", v -> confirm("Delete forever?",
                "It cannot be brought back, and merging another copy of the vault will not bring it back either.", "Delete", () -> act("purge"))), Ui.beside(this));
        } else {
            actions.addView(Ui.button(this, "Edit", v -> {
                if (!closed) { showEdit(it, it.optInt("type")); return; }
                askPassword("Master password", p -> {
                    master = p;
                    off(() -> Native.call("item", "id", shownId, "master", p), x -> {
                        if (x.optBoolean("ok") && !x.optBoolean("closed")) showEdit(x.optJSONObject("item"), x.optJSONObject("item").optInt("type"));
                        else { master = null; say("Wrong master password.", Ui.ERROR); }
                    });
                });
            }));
            actions.addView(Ui.button(this, "To trash", v -> act("trash")), Ui.beside(this));
        }
        c.addView(actions, Ui.gap(this, 16));
        String changed = s(it, "revisionDate");
        if (changed.length() >= 16) c.addView(Ui.text(this, "Changed " + changed.substring(0, 16).replace('T', ' ') + " UTC", 13, Ui.SECONDARY), Ui.gap(this, 12));
        c.addView(statusLine());
        Runnable tick = ticker;   // made by code() for this item; show() stops the one before
        ticker = null;
        show("item", scroll(c));
        ticker = tick;
        if (tick != null) ui.post(tick);
    }

    private void act(String cmd) {
        String id = shownId;
        off(() -> Native.call(cmd, "id", id), r -> {
            if (failed(r)) return;
            if (cmd.equals("purge")) showMain("Deleted for good.", Ui.SUCCESS);
            else showItem(id, cmd.equals("trash") ? "Moved to the trash." : "Restored.");
        });
    }

    private void value(LinearLayout parent, String label, String value, boolean secret) {
        if (value == null || value.isEmpty()) return;
        LinearLayout row = Ui.row(this);
        TextView l = Ui.text(this, label, 14, Ui.SECONDARY);
        l.setWidth(dp(92));
        row.addView(l);
        TextView v = secret ? Ui.mono(this, Ui.MASK, 16, Ui.TEXT) : Ui.text(this, value, 16, Ui.TEXT);
        row.addView(v, Ui.fill());
        if (secret) {
            final boolean[] shown = {false};
            Button b = Ui.button(this, "Show", null);
            b.setOnClickListener(x -> {
                shown[0] = !shown[0];
                v.setText(shown[0] ? value : Ui.MASK);
                b.setText(shown[0] ? "Hide" : "Show");
            });
            row.addView(b, Ui.beside(this));
        }
        row.addView(Ui.button(this, "Copy", x -> {
            Clip.copy(this, label, value, secret);
            say(label + " copied" + (secret ? ": cleared in " + Clip.SECONDS + " s" : ""), Ui.SUCCESS);
        }), Ui.beside(this));
        parent.addView(row, Ui.gap(this, 6));
    }

    private void older(LinearLayout parent, JSONArray history) {
        LinearLayout row = Ui.row(this);
        TextView l = Ui.text(this, "Older", 14, Ui.SECONDARY);
        l.setWidth(dp(92));
        row.addView(l);
        int n = history.length();
        TextView v = Ui.text(this, n + " kept", 16, Ui.TEXT);
        row.addView(v, Ui.fill());
        StringBuilder all = new StringBuilder();
        for (int i = 0; i < n; i++) {
            JSONObject h = history.optJSONObject(i);
            String when = s(h, "lastUsedDate");
            all.append(when.length() >= 10 ? when.substring(0, 10) : when).append("  ").append(s(h, "password")).append(i + 1 < n ? "\n" : "");
        }
        Button b = Ui.button(this, "Show", null);
        b.setOnClickListener(x -> {
            boolean showing = b.getText().toString().equals("Hide");
            v.setText(showing ? n + " kept" : all.toString());
            v.setTypeface(showing ? Typeface.DEFAULT : Typeface.MONOSPACE);
            b.setText(showing ? "Show" : "Hide");
        });
        row.addView(b, Ui.beside(this));
        parent.addView(row, Ui.gap(this, 6));
    }

    private void code(LinearLayout parent, JSONObject r) {
        LinearLayout row = Ui.row(this);
        TextView l = Ui.text(this, "Code", 14, Ui.SECONDARY);
        l.setWidth(dp(92));
        row.addView(l);
        TextView v = Ui.mono(this, "", 18, Ui.TEXT);
        row.addView(v, Ui.fill());
        final String[] code = {s(r, "code")};
        final int[] left = {r.optInt("seconds")};
        final int[] period = {Math.max(1, r.optInt("period", 30))};
        final boolean[] asking = {false};
        row.addView(Ui.button(this, "Copy", x -> {
            Clip.copy(this, "Code", code[0], true);
            say("Code copied: cleared in " + Clip.SECONDS + " s", Ui.SUCCESS);
        }), Ui.beside(this));
        parent.addView(row, Ui.gap(this, 6));
        FrameLayout track = new FrameLayout(this);
        track.setBackgroundColor(Ui.SEPARATOR);
        View bar = new View(this);
        bar.setBackgroundColor(Palette.SUCCESS_FILL);
        track.addView(bar, new FrameLayout.LayoutParams(0, dp(4)));
        LinearLayout.LayoutParams tp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(4));
        tp.leftMargin = dp(92);
        tp.topMargin = dp(4);
        parent.addView(track, tp);
        Runnable sizeBar = () -> {
            int w = track.getWidth();
            if (w <= 0) return;
            float frac = Math.max(0f, Math.min(1f, (float) Math.max(left[0], 0) / period[0]));
            ViewGroup.LayoutParams bp = bar.getLayoutParams();
            bp.width = Math.max(0, Math.round(w * frac));
            bar.setLayoutParams(bp);
            bar.setBackgroundColor(left[0] <= 5 ? Palette.WARNING_FILL : Palette.SUCCESS_FILL);
        };
        track.post(sizeBar);
        ticker = new Runnable() {
            @Override public void run() {
                if (left[0] <= 0 && !asking[0]) {
                    asking[0] = true;
                    String id = shownId, m = master;
                    off(() -> Native.call("totp", "id", id, "master", m), t -> {
                        asking[0] = false;
                        if (t.optBoolean("ok")) {
                            code[0] = s(t, "code");
                            left[0] = t.optInt("seconds");
                            period[0] = Math.max(1, t.optInt("period", 30));
                            draw();
                        }
                    });
                }
                draw();
                left[0]--;
                ui.postDelayed(this, 1000);
            }
            void draw() {
                String c = code[0];
                v.setText((c.length() == 6 ? c.substring(0, 3) + " " + c.substring(3) : c) + "   " + Math.max(left[0], 0) + " s");
                sizeBar.run();
            }
        };
    }

    private void stopTicker() {
        if (ticker != null) ui.removeCallbacks(ticker);
        ticker = null;
    }

    // ---- editing ----

    private static JSONObject fresh(int type) throws JSONException {
        JSONObject it = new JSONObject();
        it.put("type", type);
        it.put("name", "");
        it.put("favorite", false);
        it.put("reprompt", 0);
        if (type == 1) {
            JSONObject login = new JSONObject();
            login.put("username", "");
            login.put("password", "");
            login.put("totp", JSONObject.NULL);
            login.put("uris", new JSONArray());
            it.put("login", login);
        } else if (type == 2) {
            it.put("secureNote", new JSONObject().put("type", 0));
        } else if (type == 3) {
            JSONObject card = new JSONObject();
            for (String[] f : CARD) card.put(f[0], JSONObject.NULL);
            it.put("card", card);
        } else if (type == 4) {
            JSONObject identity = new JSONObject();
            for (String[] f : IDENTITY) identity.put(f[0], JSONObject.NULL);
            it.put("identity", identity);
        }
        return it;
    }

    private EditText input(LinearLayout parent, String key, String label, String value, int type) {
        parent.addView(Ui.text(this, label, 13, Ui.SECONDARY), Ui.gap(this, 10));
        EditText e = Ui.field(this, label, type);
        e.setText(value);
        parent.addView(e, Ui.gap(this, 4));
        inputs.put(key, e);
        return e;
    }

    private String text(String key) {
        EditText e = inputs.get(key);
        return e == null ? "" : e.getText().toString();
    }

    private CheckBox check(LinearLayout parent, String label, boolean on) {
        CheckBox b = new CheckBox(this) {   // no autofill type: see Ui.field
            @Override public int getAutofillType() { return AUTOFILL_TYPE_NONE; }
        };
        b.setText(label);
        b.setTextColor(Ui.TEXT);
        b.setTextSize(15);
        b.setChecked(on);
        parent.addView(b, Ui.gap(this, 8));
        return b;
    }

    private void showEdit(JSONObject item, int type) {
        stopTicker();
        try {
            editing = item == null ? fresh(type) : new JSONObject(item.toString());
        } catch (JSONException e) {
            say(e.getMessage(), Ui.ERROR);
            return;
        }
        inputs.clear();
        LinearLayout c = Ui.column(this, 16);
        c.addView(Ui.title(this, item == null ? "New " + KINDS[Math.max(0, Math.min(type, KINDS.length - 1))] : "Edit " + s(editing, "name")));
        c.addView(Ui.keyboardLine(this));
        input(c, "name", "Name", s(editing, "name"), Ui.PLAIN);
        JSONObject login = editing.optJSONObject("login"), card = editing.optJSONObject("card"), identity = editing.optJSONObject("identity");
        if (login != null) {
            input(c, "user", "User", s(login, "username"), Ui.PLAIN);
            EditText pw = input(c, "password", "Password", s(login, "password"), Ui.PASSWORD);
            LinearLayout tools = Ui.row(this);
            Button reveal = Ui.button(this, "Show", null);
            reveal.setOnClickListener(v -> {
                boolean hidden = Ui.secret(pw.getInputType()) && (pw.getInputType() & InputType.TYPE_MASK_VARIATION) == InputType.TYPE_TEXT_VARIATION_PASSWORD;
                pw.setInputType(InputType.TYPE_CLASS_TEXT | (hidden ? InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD : InputType.TYPE_TEXT_VARIATION_PASSWORD));
                pw.setTypeface(Typeface.MONOSPACE);
                pw.setSelection(pw.getText().length());
                reveal.setText(hidden ? "Hide" : "Show");
            });
            tools.addView(reveal);
            tools.addView(Ui.button(this, "New password", v -> off(() -> Native.call("generate"), r -> {
                if (failed(r)) return;
                pw.setText(s(r, "password"));
                say("A new password is in the field: Save keeps it, and the old one goes to its history.", Ui.SECONDARY);
            })), Ui.beside(this));
            c.addView(tools, Ui.gap(this, 6));
            input(c, "totp", "Authenticator key (base32 or otpauth://)", s(login, "totp"), Ui.PLAIN);
            StringBuilder lines = new StringBuilder();
            JSONArray uris = login.optJSONArray("uris");
            for (int i = 0; uris != null && i < uris.length(); i++) lines.append(i > 0 ? "\n" : "").append(s(uris.optJSONObject(i), "uri"));
            input(c, "uris", "Addresses, one a line", lines.toString(), Ui.LINES | InputType.TYPE_TEXT_VARIATION_URI);
        }
        if (card != null) for (String[] f : CARD) input(c, "card." + f[0], f[1], s(card, f[0]), SECRET.contains(f[0]) ? Ui.PASSWORD : Ui.PLAIN);
        if (identity != null) for (String[] f : IDENTITY) input(c, "identity." + f[0], f[1], s(identity, f[0]), SECRET.contains(f[0]) ? Ui.PASSWORD : Ui.PLAIN);
        input(c, "notes", "Notes", s(editing, "notes"), Ui.LINES);
        input(c, "folder", "Folder (empty: none)", item == null ? "" : shownFolder, Ui.PLAIN);
        CheckBox favorite = check(c, "Favorite", editing.optBoolean("favorite"));
        CheckBox again = check(c, "Ask for the master password again", editing.optInt("reprompt") == 1);
        LinearLayout actions = Ui.row(this);
        actions.addView(Ui.button(this, "Save", v -> saveEdit(favorite.isChecked(), again.isChecked())));
        actions.addView(Ui.button(this, "Cancel", v -> onBackPressed()), Ui.beside(this));
        c.addView(actions, Ui.gap(this, 16));
        c.addView(statusLine());
        SecureKeyboard kb = new SecureKeyboard(this, false);
        kb.setAutoHide(true);
        for (Map.Entry<String, EditText> en : inputs.entrySet()) {
            EditText f = en.getValue();
            if (Ui.secret(f.getInputType()) || "totp".equals(en.getKey())) kb.bind(f, false, "Done", () -> kb.setVisibility(View.GONE));
            else kb.hideOnFocus(f);
        }
        show("edit", dock(scroll(c), kb));
    }

    private static void put(JSONObject o, String key, String value) throws JSONException {
        o.put(key, value == null || value.isEmpty() ? JSONObject.NULL : value);
    }

    private static JSONArray uris(JSONArray old, String lines) throws JSONException {
        JSONArray out = new JSONArray();
        for (String line : lines.split("\n")) {
            String u = line.trim();
            if (u.isEmpty()) continue;
            JSONObject kept = null;
            for (int i = 0; old != null && i < old.length() && kept == null; i++) if (u.equals(s(old.optJSONObject(i), "uri"))) kept = old.optJSONObject(i);
            if (kept == null) { kept = new JSONObject(); kept.put("match", JSONObject.NULL); kept.put("uri", u); }
            out.put(kept);
        }
        return out;
    }

    private void saveEdit(boolean favorite, boolean again) {
        if (text("name").trim().isEmpty()) { say("Give it a name.", Ui.ERROR); return; }
        try {
            editing.put("name", text("name").trim());
            put(editing, "notes", text("notes"));
            editing.put("favorite", favorite);
            editing.put("reprompt", again ? 1 : 0);
            JSONObject login = editing.optJSONObject("login"), card = editing.optJSONObject("card"), identity = editing.optJSONObject("identity");
            if (login != null) {
                put(login, "username", text("user"));
                put(login, "password", text("password"));
                put(login, "totp", text("totp").trim());
                login.put("uris", uris(login.optJSONArray("uris"), text("uris")));
            }
            if (card != null) for (String[] f : CARD) put(card, f[0], text("card." + f[0]));
            if (identity != null) for (String[] f : IDENTITY) put(identity, f[0], text("identity." + f[0]));
        } catch (JSONException e) {
            say(e.getMessage(), Ui.ERROR);
            return;
        }
        final JSONObject item = editing;
        final String folder = text("folder").trim(), m = master;
        off(() -> Native.call("put", "item", item, "folder", folder, "master", m), r -> {
            if (!failed(r)) showItem(s(r, "id"), "Saved.");
        });
    }

    // ---- the generator ----

    private void showGenerator() {
        LinearLayout c = Ui.column(this, 16);
        c.addView(Ui.title(this, "Password generator"));
        TextView out = Ui.mono(this, "", 18, Ui.TEXT);
        c.addView(out, Ui.gap(this, 4));
        TextView bits = Ui.text(this, "", 13, Ui.SECONDARY);
        c.addView(bits);
        EditText length = Ui.field(this, "Length", InputType.TYPE_CLASS_NUMBER);
        length.setText("20");
        c.addView(Ui.text(this, "Length (5 to 128)", 13, Ui.SECONDARY), Ui.gap(this, 10));
        c.addView(length, Ui.gap(this, 4));
        CheckBox upper = check(c, "A-Z", true), lower = check(c, "a-z", true), digits = check(c, "0-9", true),
            special = check(c, "!@#$%^&*", true), ambiguous = check(c, "Leave out look-alikes (I l O 0 1)", false),
            words = check(c, "Words instead of characters", false), capitalize = check(c, "Capitalize the words", true),
            number = check(c, "Add a digit to the words", true);
        EditText count = Ui.field(this, "Words", InputType.TYPE_CLASS_NUMBER);
        count.setText("4");
        c.addView(Ui.text(this, "Words (3 to 20)", 13, Ui.SECONDARY), Ui.gap(this, 10));
        c.addView(count, Ui.gap(this, 4));
        Runnable make = () -> {
            int n = 20, w = 4;
            try { n = Integer.parseInt(length.getText().toString()); } catch (NumberFormatException e) { /* keep 20 */ }
            try { w = Integer.parseInt(count.getText().toString()); } catch (NumberFormatException e) { /* keep 4 */ }
            final int len = n, many = words.isChecked() ? w : 0;
            final boolean u = upper.isChecked(), l = lower.isChecked(), d = digits.isChecked(), sp = special.isChecked(),
                a = ambiguous.isChecked(), cap = capitalize.isChecked(), num = number.isChecked();
            off(() -> Native.call("generate", "length", len, "words", many, "upper", u, "lower", l, "digits", d, "special", sp,
                "avoid_ambiguous", a, "capitalize", cap, "number", num, "separator", "-"), r -> {
                if (failed(r)) return;
                out.setText(s(r, "password"));
                bits.setText(r.optInt("bits") + " bits of randomness");
            });
        };
        LinearLayout actions = Ui.row(this);
        actions.addView(Ui.button(this, "New", v -> make.run()));
        actions.addView(Ui.button(this, "Copy", v -> {
            Clip.copy(this, "Password", out.getText().toString(), true);
            say("Copied: cleared in " + Clip.SECONDS + " s", Ui.SUCCESS);
        }), Ui.beside(this));
        c.addView(actions, Ui.gap(this, 16));
        c.addView(statusLine());
        show("generator", scroll(c));
        make.run();
    }

    private void changePassword() {
        LinearLayout box = Ui.column(this, 12);
        EditText now = Ui.field(this, "Master password now", Ui.PASSWORD), a = Ui.field(this, "New master password", Ui.PASSWORD),
            b = Ui.field(this, "New, again", Ui.PASSWORD);
        box.addView(Ui.keyboardLine(this));
        box.addView(now);
        box.addView(a, Ui.gap(this, 8));
        box.addView(b, Ui.gap(this, 8));
        SecureKeyboard kb = new SecureKeyboard(this, true);
        kb.bind(now, false, "Next", a::requestFocus);
        kb.bind(a, false, "Next", b::requestFocus);
        kb.bind(b, false, null, null);
        box.addView(kb, Ui.gap(this, 8));
        dialog(new AlertDialog.Builder(this).setTitle("Change the master password").setView(scroll(box)).setPositiveButton("Change", (d, w) -> {
            String old = now.getText().toString(), p = a.getText().toString(), q = b.getText().toString();
            if (p.isEmpty() || !p.equals(q)) { say("The new ones are empty or do not match: nothing changed.", Ui.ERROR); return; }
            say("Changing (a few seconds)…", Ui.SECONDARY);
            off(() -> Native.call("passwd", "master", old, "password", p), r -> {
                if (failed(r)) return;
                boolean had = Bio.on(this);
                Bio.forget(this);   // the kept key belonged to the old password
                String note = r.has("note") ? " " + s(r, "note") + " (Menu › Recovery code)." : "";   // the code dropped
                if (r.has("note")) hasCode = false;
                say((had ? "Changed. Backups made before now still open with the old password. Fingerprint unlock is off: "
                    + "turn it on again in the menu." : "Changed. Backups made before now still open with the old password.") + note,
                    note.isEmpty() ? Ui.SUCCESS : Ui.WARNING);
            });
        }).setNegativeButton("Cancel", null));
    }

    // ---- files ----

    private void pick(int request) {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*");
        try { startActivityForResult(i, request); } catch (ActivityNotFoundException e) { say("No file picker on this phone.", Ui.ERROR); }
    }

    private void create(int request, String name, String mime) {
        Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType(mime).putExtra(Intent.EXTRA_TITLE, name);
        try { startActivityForResult(i, request); } catch (ActivityNotFoundException e) { say("No file picker on this phone.", Ui.ERROR); }
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (result != RESULT_OK || data == null || data.getData() == null) return;
        Uri uri = data.getData();
        switch (request) {
            case OPEN: off(() -> bringIn(uri), r -> { if (!failed(r)) showLocked(s(r, "message")); }); break;
            case IMPORT: say("Importing…", Ui.SECONDARY); importFrom(uri, null, null); break;
            case MERGE: mergeFrom(uri); break;
            case SAVE_COPY: off(() -> {
                byte[] vault = new byte[(int) Native.file(this).length()];
                try (InputStream in = new FileInputStream(Native.file(this))) {
                    int got = 0;
                    for (int n; got < vault.length && (n = in.read(vault, got, vault.length - got)) > 0; ) got += n;
                    if (got != vault.length) return Native.failure("The vault file could not be read whole.");
                }
                try (OutputStream out = getContentResolver().openOutputStream(uri, "wt")) {
                    if (out == null) return Native.failure("The place chosen could not be written.");
                    out.write(vault);
                    out.flush();
                }
                if (!Arrays.equals(read(uri, vault.length + 1), vault)) return Native.failure("The copy did not read back as written: it is not counted.");
                boolean here = onThisPhone(uri);
                JSONObject rec = Native.call("copied", "how", here ? "same disk" : "android", "place", String.valueOf(uri.getAuthority()));
                if (!rec.optBoolean("ok")) return rec;
                return done(here ? "A copy is saved and read back, on this phone's own storage: a lost or broken phone takes both. "
                    + "Save one to another place too (a computer, a cloud drive, an SD card)."
                    : "A copy is saved and read back whole. It opens with the master password, in Vault on any device.");
            }, r -> { if (!failed(r)) showMain(s(r, "message"), Ui.SUCCESS); }); break;
            case CHECK_COPY: checkCopy(uri); break;
            case EXPORT: off(() -> {
                File t = new File(getCacheDir(), "export.json");
                try {
                    String master = exportMaster;
                    exportMaster = null;
                    JSONObject r = Native.call("export", "path", t.getPath(), "master", master == null ? "" : master);
                    if (!r.optBoolean("ok")) return r;
                    try (InputStream in = new FileInputStream(t); OutputStream out = getContentResolver().openOutputStream(uri)) { copy(in, out); }
                    return done("Exported, not encrypted: delete that file once it has done its job.");
                } finally {
                    blank(t);
                }
            }, r -> { if (!failed(r)) say(s(r, "message"), Ui.WARNING); }); break;
            case PICK_KEYFILE:
            case PICK_MAKE_KEYFILE: {
                final String label = shortName(uri);
                off(() -> {
                    byte[] bytes = read(uri, 16 << 20);
                    if (bytes.length == 0) return Native.failure("Keyfile is empty.");
                    File t = keyfileTmp();
                    try (FileOutputStream out = new FileOutputStream(t)) {
                        out.write(bytes);
                        out.getFD().sync();
                    } finally {
                        Arrays.fill(bytes, (byte) 0);
                    }
                    return done(label + " (" + bytes.length + " B)");
                }, r -> {
                    if (failed(r)) { clearKeyfile(); return; }
                    keyfileLabel = s(r, "message");
                    if (keyfileNote != null) {
                        keyfileNote.setText("● Keyfile attached: " + keyfileLabel);
                        keyfileNote.setTextColor(Ui.SUCCESS);
                    }
                    say("Keyfile attached.", Ui.SUCCESS);
                });
                break;
            }
            case MAKE_KEYFILE: off(() -> {
                File t = new File(getCacheDir(), "new-keyfile.tmp");
                blank(t);
                try {
                    JSONObject r = Native.call("makekeyfile", "path", t.getPath());
                    if (!r.optBoolean("ok")) return r;
                    try (InputStream in = new FileInputStream(t); OutputStream out = getContentResolver().openOutputStream(uri, "wt")) { copy(in, out); }
                    return done("Saved 256-bit keyfile. Keep a backup copy alongside your vault.");
                } finally {
                    blank(t);
                }
            }, r -> { if (!failed(r)) say(s(r, "message"), Ui.SUCCESS); }); break;
            default: break;
        }
    }

    private byte[] read(Uri uri, int most) throws IOException {
        try (InputStream in = getContentResolver().openInputStream(uri)) {
            if (in == null) throw new IOException("the file could not be opened");
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] b = new byte[65536];
            for (int n; (n = in.read(b)) > 0; ) {
                if (out.size() + n > most) throw new IOException("the file is larger than " + (most >> 20) + " MB");
                out.write(b, 0, n);
            }
            return out.toByteArray();
        }
    }

    private static boolean isVault(byte[] data) {
        if (data.length < MAGIC.length) return false;
        for (int i = 0; i < MAGIC.length; i++) if (data[i] != MAGIC[i]) return false;
        return true;
    }

    private static void copy(InputStream in, OutputStream out) throws IOException {
        if (out == null) throw new IOException("the place chosen could not be written");
        byte[] b = new byte[65536];
        for (int n; (n = in.read(b)) > 0; ) out.write(b, 0, n);
        out.flush();
    }

    /** Overwritten with zeros, then removed: what is left of a plain-text file. */
    private static void blank(File f) {
        if (!f.exists()) return;
        try (FileOutputStream out = new FileOutputStream(f, true)) {
            out.getChannel().position(0);
            byte[] zero = new byte[65536];
            for (long left = f.length(); left > 0; left -= zero.length) out.write(zero, 0, (int) Math.min(left, zero.length));
            out.getFD().sync();
        } catch (IOException e) {
            // removed below all the same
        }
        if (!f.delete()) f.deleteOnExit();
    }

    /** The first vault on this phone: a vault file copied in whole (written, flushed, then put in place). */
    private JSONObject bringIn(Uri uri) throws IOException {
        byte[] data = read(uri, 256 << 20);
        if (!isVault(data)) return Native.failure("That is not a vault file. A Bitwarden export goes in through Menu › Import, after making a vault.");
        File target = Native.file(this), fresh = new File(getFilesDir(), "passwords.vault.new");
        if (target.exists()) return Native.failure("This phone has a vault already: bring the file in through Menu › merge.");
        try (FileOutputStream out = new FileOutputStream(fresh)) {
            out.write(data);
            out.getFD().sync();
        }
        if (!fresh.renameTo(target)) return Native.failure("The vault file could not be put in place.");
        return done("Vault file brought in: unlock it with its master password.");
    }

    private void mergeFrom(Uri uri) {
        off(() -> {
            byte[] data = read(uri, 256 << 20);
            if (!isVault(data)) return Native.failure("That is not a vault file (an export goes in through Import).");
            File t = new File(getCacheDir(), "merge.vault");
            try (FileOutputStream out = new FileOutputStream(t)) { out.write(data); }
            return done(t.getPath());
        }, r -> {
            if (failed(r)) return;
            String path = s(r, "message");
            say("Merging…", Ui.SECONDARY);
            off(() -> Native.call("merge", "path", path), k -> {   /* a copy of this vault opens with its key: no password asked */
                if (k.optBoolean("ok") || !s(k, "error").contains("not with this vault's key")) {
                    new File(path).delete();
                    new File(path + ".lock").delete();
                    if (failed(k)) return;
                    showMain("Merged: " + k.optInt("added") + " new, " + k.optInt("updated") + " newer.", Ui.SUCCESS);
                    return;
                }
                askOther(path);
            });
        });
    }

    private void askOther(String path) {
        {
            askPassword("Master password of that vault file", p -> {
                say("Merging…", Ui.SECONDARY);
                off(() -> {
                    JSONObject m = Native.call("merge", "path", path, "password", p);
                    new File(path).delete();
                    new File(path + ".lock").delete();
                    return m;
                }, x -> {
                    if (failed(x)) return;
                    showMain("Merged: " + x.optInt("added") + " new, " + x.optInt("updated") + " newer.", Ui.SUCCESS);
                });
            });
        }
    }

    /** On this phone's own storage, not elsewhere: decided by its provider (Places). */
    private static boolean onThisPhone(Uri uri) {
        String id;
        try { id = DocumentsContract.getDocumentId(uri); } catch (IllegalArgumentException e) { id = null; }
        return Places.onThisPhone(uri.getAuthority(), id);
    }

    /** A copy someone kept, read with the open vault's key from a copy of it here (nothing is written to theirs); Merge it
     *  brings its items in, keeping both versions of anything changed in both. */
    private void checkCopy(Uri uri) {
        File t = new File(getCacheDir(), "check.vault");
        off(() -> {
            byte[] data = read(uri, 256 << 20);
            if (!isVault(data)) return Native.failure("That is not a vault file.");
            try (FileOutputStream out = new FileOutputStream(t)) { out.write(data); }
            return Native.call("checkcopy", "path", t.getPath());
        }, r -> {
            if (failed(r)) { t.delete(); return; }
            AlertDialog.Builder b = new AlertDialog.Builder(this).setTitle(r.optBoolean("opens") ? "The copy opens" : "The copy does not open")
                .setMessage(s(r, "report")).setNegativeButton("Close", (d, w) -> t.delete());
            if (r.optBoolean("opens")) b.setPositiveButton("Merge it", (d, w) -> {
                say("Merging…", Ui.SECONDARY);
                off(() -> { JSONObject m = Native.call("merge", "path", t.getPath()); t.delete(); return m; }, x -> {
                    if (failed(x)) return;
                    showMain("Merged: " + x.optInt("added") + " new, " + x.optInt("updated") + " newer, " + x.optInt("conflicts")
                        + " kept both ways.", Ui.SUCCESS);
                });
            });
            dialog(b.setOnCancelListener(d -> t.delete()));
        });
    }

    // ---- the recovery code ----

    private boolean hasCode;   // the open vault has a recovery code (from unlock's reply, and after one is made)

    /** A new recovery code, shown once; one made before is replaced (asked first). */
    private void makeCode() {
        Runnable make = () -> askPassword("A recovery code: the master password first", master -> {
            say("Making the code (a few seconds)…", Ui.SECONDARY);
            off(() -> Native.call("makecode", "master", master), r -> {
                if (!r.optBoolean("ok") && s(r, "error").contains("wrong master")) { say("Wrong master password: no code made.", Ui.ERROR); return; }
                if (failed(r)) return;
                boolean had = hasCode;
                String sheet = s(r, "sheet");
                AlertDialog.Builder b = new AlertDialog.Builder(this).setTitle("Recovery code: shown this once")
                    .setMessage(s(r, "code") + "\n\nWrite it on paper and keep it apart from this phone: whoever has it opens the vault. "
                        + "It takes effect when you tap Written down. If the master password is forgotten: on the lock screen, "
                        + "\"Forgot it? Open with the recovery code\", this code, then a new master password."
                        + (had ? "\n\nThe code made before then opens only backups made before."
                        : "\n\nThis 256-bit post-quantum (ML-KEM-1024) recovery code keeps working across master password changes "
                        + "(format 4, Vault 0.8.0 or later)."))
                    .setPositiveButton("Written down", (d, w) -> {   // only now in force: the code held so far works until this
                        say("Putting the code in force…", Ui.SECONDARY);
                        off(() -> Native.call("keepcode"), k -> {
                            if (failed(k)) return;
                            hasCode = true;
                            vaultFormat = 4;
                            updateBadge();
                            say(k.has("note") ? s(k, "note") : "The new recovery code is in force.", k.has("note") ? Ui.WARNING : Ui.SUCCESS);
                        });
                    })
                    .setNegativeButton("Not now", (d, w) -> say(had ? "No new code: the one made before still opens the vault."
                        : "No code was made.", Ui.SECONDARY))
                    .setNeutralButton("Print a page", null)
                    .setCancelable(false);
                AlertDialog d = b.create();
                Native.quiet(this, d);
                d.setOnShowListener(x -> d.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(v -> printSheet(sheet)));   // the code stays shown
                d.show();
            });
        });
        if (!hasCode) { make.run(); return; }
        confirm("Make a new recovery code?", "The one made before will stop opening the vault (backups made before keep it).", "Make it", make);
    }

    static final String CANT_PRINT = "This device can't print. Write the code down.";

    /** Printing here: Android's print framework (android.software.print), its PrintManager, and at least one print
     *  service installed (a printer's plugin, Android's Default Print Service). Without them print() returns null or
     *  shows nothing (a Rigol oscilloscope's Android 7.1: silent). */
    private boolean canPrint() {
        PackageManager p = getPackageManager();
        return p.hasSystemFeature(PackageManager.FEATURE_PRINTING) && getSystemService(PRINT_SERVICE) != null
            && !p.queryIntentServices(new Intent("android.printservice.PrintService"), 0).isEmpty();
    }

    /** Said over the recovery code's dialog, which stays: the code is still there to write down. */
    private void cantPrint() {
        dropPrint();
        dialog(new AlertDialog.Builder(this).setMessage(CANT_PRINT).setPositiveButton("OK", null));
    }

    /** The recovery page through Android's own print service (a printer, or Save as PDF): laid out in a WebView with no
     *  network and no script; nothing is kept by vault. */
    private void printSheet(String sheet) {
        if (sheet.isEmpty()) { say("No page to print.", Ui.ERROR); return; }
        if (!canPrint()) { cantPrint(); return; }
        WebView w = new WebView(this);
        w.getSettings().setJavaScriptEnabled(false);
        w.getSettings().setBlockNetworkLoads(true);
        w.setWebViewClient(new WebViewClient() {
            @Override public void onPageFinished(WebView view, String url) {
                PrintManager pm = (PrintManager) getSystemService(PRINT_SERVICE);
                if (pm == null) { cantPrint(); return; }
                final PrintDocumentAdapter a = view.createPrintDocumentAdapter("vault-recovery-code");
                if (pm.print("Vault recovery code", new PrintDocumentAdapter() {   // the page's WebView goes when printing ends
                    @Override public void onStart() { a.onStart(); }
                    @Override public void onLayout(PrintAttributes o, PrintAttributes n, CancellationSignal c, LayoutResultCallback cb, Bundle x) { a.onLayout(o, n, c, cb, x); }
                    @Override public void onWrite(PageRange[] p, ParcelFileDescriptor d, CancellationSignal c, WriteResultCallback cb) { a.onWrite(p, d, c, cb); }
                    @Override public void onFinish() { a.onFinish(); dropPrint(); }
                }, new PrintAttributes.Builder().build()) == null) cantPrint();
            }
        });
        printing = w;
        w.loadDataWithBaseURL(null, "<html><body><pre style=\"font:12pt monospace;white-space:pre-wrap\">" + TextUtils.htmlEncode(sheet)
            + "</pre></body></html>", "text/html", "UTF-8", null);
    }

    /** The recovery page's WebView holds the code: destroyed when printing ends and at lock. */
    private void dropPrint() {
        if (printing != null) { printing.destroy(); printing = null; }
    }

    /** The master password forgotten: the code opens the vault, then a new master password is set. */
    private void recover() {
        EditText code = Ui.field(this, "Recovery code", Ui.CODE);   // shown, never learned by the keyboard
        dialog(new AlertDialog.Builder(this).setTitle("Open with the recovery code").setView(fieldBox(code)).setPositiveButton("Open", (d, w) -> {
            String text = code.getText().toString();
            say("Opening…", Ui.SECONDARY);
            off(() -> Native.call("unlock", "code", text), r -> {
                if (failed(r)) return;
                vaultFormat = r.optInt("format", 0);
                hasCode = r.optBoolean("hasCode");
                hasKeyfile = r.optBoolean("hasKeyfile");
                newMaster();
            });
        }).setNegativeButton("Cancel", null));
    }

    /** Opened by the recovery code: a new master password is set, or the vault locks again. */
    private void newMaster() {
        LinearLayout box = Ui.column(this, 12);
        EditText a = Ui.field(this, "New master password", Ui.PASSWORD), b = Ui.field(this, "Again", Ui.PASSWORD);
        box.addView(Ui.keyboardLine(this));
        box.addView(a);
        box.addView(b, Ui.gap(this, 8));
        SecureKeyboard kb = new SecureKeyboard(this, true);
        kb.bind(a, false, "Next", b::requestFocus);
        kb.bind(b, false, null, null);
        box.addView(kb, Ui.gap(this, 8));
        dialog(new AlertDialog.Builder(this).setTitle("Opened: a new master password").setView(scroll(box))
            .setPositiveButton("Set it", (d, w) -> {
                String p = a.getText().toString(), q = b.getText().toString();
                if (p.isEmpty() || !p.equals(q)) {
                    off(() -> Native.call("lock"), x -> showLocked("The two were empty or did not match: open with the code again."));
                    return;
                }
                off(() -> Native.call("passwd", "password", p), x -> {
                    if (failed(x)) return;
                    Bio.forget(this);   // a key kept for the old password opens nothing now
                    getSharedPreferences("vault", 0).edit().putLong("practiced", System.currentTimeMillis()).apply();
                    showMain("The new master password is set, and the recovery code keeps working.", Ui.SUCCESS);
                });
            }).setCancelable(false));
    }
}
