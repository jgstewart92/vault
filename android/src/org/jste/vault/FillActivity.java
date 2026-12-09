package org.jste.vault;

import android.annotation.TargetApi;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.assist.AssistStructure;
import android.content.Intent;
import android.graphics.drawable.ColorDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.Parcelable;
import android.service.autofill.Dataset;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.View;
import android.view.ViewGroup;
import android.view.autofill.AutofillManager;
import android.view.inputmethod.EditorInfo;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONArray;
import org.json.JSONObject;

/** What an autofill entry asks before it fills: unlock the vault, the master password again for one login, a search
    for a login, or (after a sign-in) unlock to save it. Started by the system; its result goes back to the form. */
@TargetApi(26)
public final class FillActivity extends Activity {
    static volatile String[] pending;   // a sign-in to save once unlocked: address, user, password, name (in this process only)

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final ExecutorService work = Executors.newSingleThreadExecutor();
    private Form form;
    private String mode, id;
    private LinearLayout page;
    private TextView status;

    @Override protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        Native.open(this);
        Native.secure(this);
        Intent i = getIntent();
        mode = i.getStringExtra("mode");
        id = i.getStringExtra("id");
        form = Form.read((AssistStructure) i.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE), Form.signer(getPackageManager()));
        page = Ui.column(this, 16);
        page.setBackgroundColor(Ui.BACKGROUND);
        Ui.clearOfBars(page);
        setContentView(page);
        setResult(RESULT_CANCELED);
        if ("save".equals(mode) || !Native.unlocked()) askUnlock(); else next();
    }

    @Override protected void onDestroy() {
        work.shutdown();
        super.onDestroy();
    }

    private void say(String text, int color) {
        if (status == null) return;
        status.setText(text);
        status.setTextColor(color);
    }

    private void clear(String title) {
        page.removeAllViews();
        page.addView(Ui.title(this, title));
        status = Ui.text(this, "", 14, Ui.SECONDARY);
    }

    private interface Got { void with(String text); }

    private void password(String title, String explain, String button, Got then) {
        clear(title);
        if (explain != null) page.addView(Ui.text(this, explain, 15, Ui.SECONDARY));
        EditText pw = Ui.field(this, "Master password", Ui.PASSWORD);
        pw.setImeOptions(EditorInfo.IME_ACTION_GO);
        Button go = Ui.button(this, button, null);
        Runnable send = () -> {
            String p = pw.getText().toString();
            if (p.isEmpty()) return;
            pw.setText("");
            say("Opening…", Ui.SECONDARY);
            then.with(p);
        };
        go.setOnClickListener(v -> send.run());
        pw.setOnEditorActionListener((v, a, e) -> { send.run(); return true; });
        page.addView(Ui.keyboardLine(this), Ui.gap(this, 12));
        page.addView(pw, Ui.gap(this, 12));
        page.addView(go, Ui.gap(this, 12));
        page.addView(status);
        SecureKeyboard kb = new SecureKeyboard(this, true);
        kb.bind(pw, false, button, send);
        page.addView(kb, Ui.gap(this, 12));
        pw.requestFocus();
    }

    private void askUnlock() {
        if (Native.unlocked()) { next(); return; }
        if (Bio.on(this) && Bio.can(this)) {   // the fingerprint first; the master password when it is not given
            Bio.open(this, "Unlock Vault", (hex, why) -> {
                if (hex == null) { askPassword(); return; }
                work.execute(() -> {
                    JSONObject r = Native.call("unlock", "key", hex);
                    ui.post(() -> {
                        if (r.optBoolean("ok")) { next(); return; }
                        Bio.forget(this);   // the master password changed since: the kept key is no use
                        askPassword();
                        say("Fingerprint unlock was turned off: the master password changed.", Ui.WARNING);
                    });
                });
            });
            return;
        }
        askPassword();
    }

    private void askPassword() {
        password("Vault is locked", "save".equals(mode) ? "Unlock it to save this sign-in." : "Unlock it to fill this form.", "Unlock", p ->
            work.execute(() -> {
                JSONObject r = Native.call("unlock", "password", p);
                ui.post(() -> { if (r.optBoolean("ok")) next(); else say(r.optString("error"), Ui.ERROR); });
            }));
    }

    private void next() {
        if ("save".equals(mode)) save(null);
        else if ("again".equals(mode)) again();
        else if ("pick".equals(mode)) pick();
        else finishWith(form == null ? null : Fill.response(this, form));
    }

    private void finishWith(Parcelable result) {
        if (result == null) { finish(); return; }
        setResult(RESULT_OK, new Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, result));
        finish();
    }

    /** One login that asks for the master password before it fills. */
    private void again() {
        password("This login asks for the master password", null, "Fill", p -> work.execute(() -> {
            JSONObject item = new JSONObject();
            try { item.put("id", id); item.put("name", ""); } catch (Exception e) { /* cannot happen */ }
            Dataset d = form == null ? null : Fill.dataset(this, form, item, p);
            ui.post(() -> { if (d != null) finishWith(d); else say("Wrong master password.", Ui.ERROR); });
        }));
    }

    /** Any login in the vault, found by a search. */
    private void pick() {
        clear("Fill with a login");
        String asker = form == null ? "this form" : form.asker(label(form.packageName));
        page.addView(Ui.text(this, "Asked by " + asker, 15, Ui.SECONDARY), Ui.gap(this, 8));
        EditText search = Ui.field(this, "Search", Ui.PLAIN);
        ListView list = new ListView(this);
        list.setDivider(new ColorDrawable(Ui.SEPARATOR));
        list.setDividerHeight(1);
        list.setOverScrollMode(View.OVER_SCROLL_NEVER);
        list.setSelector(new ColorDrawable(0));
        List<JSONObject> rows = new ArrayList<>();
        ArrayAdapter<JSONObject> adapter = new ArrayAdapter<JSONObject>(this, 0, rows) {
            @Override public View getView(int i, View old, ViewGroup parent) {
                TextView t = old instanceof TextView ? (TextView) old : Ui.text(FillActivity.this, "", 16, Ui.TEXT);
                t.setPadding(Ui.dp(FillActivity.this, 8), Ui.dp(FillActivity.this, 12), Ui.dp(FillActivity.this, 8), Ui.dp(FillActivity.this, 12));
                JSONObject r = rows.get(i);
                String user = r.isNull("username") ? "" : r.optString("username");
                t.setText(r.optString("name") + (user.isEmpty() ? "" : "  ·  " + user) + (r.optBoolean("reprompt") ? "  ·  asks again" : ""));
                return t;
            }
        };
        list.setAdapter(adapter);
        Runnable find = () -> {
            String q = search.getText().toString();
            work.execute(() -> {
                JSONObject r = Native.call("list", "filter", "logins", "query", q);
                ui.post(() -> {
                    rows.clear();
                    JSONArray a = r.optJSONArray("items");
                    for (int i = 0; a != null && i < a.length(); i++) rows.add(a.optJSONObject(i));
                    adapter.notifyDataSetChanged();
                    say(rows.isEmpty() ? "No login holds every word searched." : rows.size() + " logins", Ui.SECONDARY);
                });
            });
        };
        search.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence t, int a, int b, int c) {}
            @Override public void onTextChanged(CharSequence t, int a, int b, int c) {}
            @Override public void afterTextChanged(Editable t) { ui.removeCallbacks(find); ui.postDelayed(find, 150); }
        });
        list.setOnItemClickListener((p, v, position, rowId) -> {
            JSONObject chosen = rows.get(position);
            work.execute(() -> {
                boolean saved = savedFor(chosen.optString("id"));
                ui.post(() -> { if (saved) take(chosen); else notSavedFor(chosen, asker, () -> take(chosen)); });
            });
        });
        page.addView(search, Ui.gap(this, 8));
        page.addView(status);
        page.addView(list, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        find.run();
    }

    private String label(String packageName) {
        try {
            return String.valueOf(getPackageManager().getApplicationLabel(getPackageManager().getApplicationInfo(packageName, 0)));
        } catch (Exception e) {
            return packageName;
        }
    }

    /** Whether vault's own rule matches the login to the app or site that asks (as the list under a field does). */
    private boolean savedFor(String itemId) {
        if (form == null) return false;
        JSONArray a = Native.call("match", "url", form.uri()).optJSONArray("items");
        for (int i = 0; a != null && i < a.length(); i++) {
            JSONObject it = a.optJSONObject(i);
            if (it != null && itemId.equals(it.optString("id"))) return true;
        }
        return false;
    }

    private void take(JSONObject chosen) {
        if (chosen.optBoolean("reprompt")) { id = chosen.optString("id"); again(); return; }
        work.execute(() -> {
            Dataset d = form == null ? null : Fill.dataset(this, form, chosen, null);
            ui.post(() -> { if (d != null) finishWith(d); else say("That login has nothing for these fields.", Ui.ERROR); });
        });
    }

    /** A login saved for another app or site: filled only once the person says so, told who asks. */
    private void notSavedFor(JSONObject chosen, String asker, Runnable then) {
        AlertDialog d = new AlertDialog.Builder(this).setTitle("Not saved for " + asker)
            .setMessage(chosen.optString("name") + " was not saved for " + asker + ". An app or page can copy another's name and "
                + "look to be given its password: fill it only if you are sure it belongs here.")
            .setPositiveButton("Fill anyway", (x, y) -> then.run()).setNegativeButton("Cancel", null).create();
        Native.quiet(this, d);
        d.show();
    }

    /** A sign-in saved once unlocked; a login that asks for the master password again asks here. */
    private void save(String master) {
        String[] p = pending;
        if (p == null) { finish(); return; }
        work.execute(() -> {
            JSONObject r = Native.call("save", "url", p[0], "username", p[1], "password", p[2], "name", p.length > 3 ? p[3] : null, "master", master);
            ui.post(() -> {
                if (r.optBoolean("ok")) {
                    pending = null;
                    Toast.makeText(this, r.has("added") ? "Saved in Vault: " + r.optString("added") : "Updated in Vault: " + r.optString("updated"), Toast.LENGTH_SHORT).show();
                    setResult(RESULT_OK);
                    finish();
                } else if (r.optString("error").startsWith("reprompt")) {
                    password("This login asks for the master password", "Saving changes its password.", "Save", this::save);
                    if (master != null) say("Wrong master password.", Ui.ERROR);
                } else {
                    say(r.optString("error"), Ui.ERROR);
                }
            });
        });
    }
}
