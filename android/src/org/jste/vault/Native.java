package org.jste.vault;

import android.app.Activity;
import android.app.Dialog;
import android.content.Context;
import android.os.Build;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.json.JSONException;
import org.json.JSONObject;

/** vault's C core (session.c): one vault, requests as JSON, one at a time. */
final class Native {
    static { System.loadLibrary("vault"); }
    private Native() {}

    private static native void start(byte[] path, byte[] version);
    private static native byte[] request(byte[] json);
    private static native byte[] importBytes(byte[] data, byte[] password);
    static native boolean unlocked();

    private static boolean started;

    /** The vault in the app's own storage, opened once per process (the app and the autofill service share it). */
    static synchronized void open(Context c) {
        if (started) return;
        String version = "?";
        try { version = c.getPackageManager().getPackageInfo(c.getPackageName(), 0).versionName; } catch (Exception e) { /* keep "?" */ }
        File file = new File(c.getFilesDir(), "passwords.vault");
        start(file.getPath().getBytes(StandardCharsets.UTF_8), version.getBytes(StandardCharsets.UTF_8));
        started = true;
    }

    static File file(Context c) { return new File(c.getFilesDir(), "passwords.vault"); }

    /** {"cmd": cmd, key: value, ...} (null values left out): the reply, {"ok":false,"error":...} on any failure. */
    static JSONObject call(String cmd, Object... pairs) {
        JSONObject request = new JSONObject();
        try {
            request.put("cmd", cmd);
            for (int i = 0; i + 1 < pairs.length; i += 2) if (pairs[i + 1] != null) request.put((String) pairs[i], pairs[i + 1]);
        } catch (JSONException e) {
            return failure(e.getMessage());
        }
        byte[] in = request.toString().getBytes(StandardCharsets.UTF_8);
        byte[] out = request(in);
        Arrays.fill(in, (byte) 0);
        try {
            return new JSONObject(new String(out, StandardCharsets.UTF_8));
        } catch (JSONException e) {
            return failure("unreadable reply");
        } finally {
            Arrays.fill(out, (byte) 0);
        }
    }

    /** Another manager's export: "ok" and a report, "error" and why, or "ask" and why when a Bitwarden export protected by
        a file password wants it (none given, or a wrong one). password null: none yet. The caller wipes data. */
    static String[] importExport(byte[] data, String password) {
        byte[] pw = password == null ? null : password.getBytes(StandardCharsets.UTF_8);
        byte[] r = importBytes(data, pw);
        if (pw != null) Arrays.fill(pw, (byte) 0);
        String s = new String(r, StandardCharsets.UTF_8);
        return new String[] {s.startsWith("+") ? "ok" : s.startsWith("?") ? "ask" : "error", s.substring(1)};
    }

    static JSONObject failure(String why) {
        JSONObject j = new JSONObject();
        try { j.put("ok", false); j.put("error", why == null ? "failed" : why); } catch (JSONException e) { /* cannot happen */ }
        return j;
    }

    static boolean screenshots(Context c) { return c.getSharedPreferences("vault", 0).getBoolean("screenshots", false); }

    /** No screenshots, screen recordings or recent-apps pictures of the vault unless the person allowed them; no other
        autofill service (another password manager) is asked to fill or save vault's own fields. Every window: the
        activities' and every dialog's (quiet). */
    static void secure(Context c, Window w) {
        if (w == null) return;
        if (screenshots(c)) w.clearFlags(WindowManager.LayoutParams.FLAG_SECURE);
        else w.addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        w.getDecorView().setFilterTouchesWhenObscured(true);   // no tap goes through another app's window drawn over it
        if (Build.VERSION.SDK_INT >= 26)   // the window and all in it unimportant for autofill: no session starts for its fields
            w.getDecorView().setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
    }

    static void secure(Activity a) { secure(a, a.getWindow()); }

    static void quiet(Context c, Dialog d) {
        Window w = d.getWindow();
        if (w == null) return;
        w.setWindowAnimations(0);
        secure(c, w);
    }
}
