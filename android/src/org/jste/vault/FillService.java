package org.jste.vault;

import android.annotation.TargetApi;
import android.app.assist.AssistStructure;
import android.os.Build;
import android.os.CancellationSignal;
import android.service.autofill.AutofillService;
import android.service.autofill.FillCallback;
import android.service.autofill.FillContext;
import android.service.autofill.FillRequest;
import android.service.autofill.SaveCallback;
import android.service.autofill.SaveRequest;
import android.widget.Toast;
import java.util.List;
import org.json.JSONObject;

/** Android's autofill service (Settings > Passwords and autofill > Vault): logins offered under sign-in fields, new ones saved. */
@TargetApi(26)
public final class FillService extends AutofillService {
    private static AssistStructure last(List<FillContext> contexts) {
        return contexts == null || contexts.isEmpty() ? null : contexts.get(contexts.size() - 1).getStructure();
    }

    /** A new login's name: the app's own label, or the site. */
    private String name(Form f) {
        if (f.webDomain != null && f.uri().startsWith("http")) return f.webDomain.startsWith("www.") ? f.webDomain.substring(4) : f.webDomain;
        try {
            return String.valueOf(getPackageManager().getApplicationLabel(getPackageManager().getApplicationInfo(f.packageName, 0)));
        } catch (Exception e) {
            return f.packageName;
        }
    }

    @Override public void onFillRequest(FillRequest request, CancellationSignal cancel, FillCallback callback) {
        Form f = Form.read(last(request.getFillContexts()), Form.signer(getPackageManager()));
        if (f == null || !f.usable() || f.packageName.equals(getPackageName()) || f.extensionPage()) { callback.onSuccess(null); return; }
        Native.open(this);
        new Thread(() -> {
            try {
                callback.onSuccess(Fill.response(this, f));
            } catch (RuntimeException e) {
                callback.onFailure(String.valueOf(e.getMessage()));
            }
        }).start();
    }

    @Override public void onSaveRequest(SaveRequest request, SaveCallback callback) {
        Form f = Form.read(last(request.getFillContexts()), Form.signer(getPackageManager()));
        if (f == null || f.password == null || f.passwordValue.isEmpty()) { callback.onSuccess(); return; }
        Native.open(this);
        FillActivity.pending = new String[] {f.uri(), f.userValue, f.passwordValue, name(f)};
        if (!Native.unlocked()) {
            if (Build.VERSION.SDK_INT >= 28) callback.onSuccess(Fill.ask(this, "save", null, f));
            else { FillActivity.pending = null; callback.onFailure("Vault is locked: open Vault, unlock it, then sign in again to save."); }
            return;
        }
        new Thread(() -> {
            String[] p = FillActivity.pending;
            JSONObject r = p == null ? Native.failure("nothing to save") : Native.call("save", "url", p[0], "username", p[1], "password", p[2], "name", p[3]);
            if (r.optBoolean("ok")) {
                FillActivity.pending = null;
                String said = r.has("added") ? "Saved in Vault: " + r.optString("added") : "Updated in Vault: " + r.optString("updated");
                new android.os.Handler(getMainLooper()).post(() -> Toast.makeText(this, said, Toast.LENGTH_SHORT).show());
                callback.onSuccess();
            } else if (r.optString("error").startsWith("reprompt") && Build.VERSION.SDK_INT >= 28) {
                callback.onSuccess(Fill.ask(this, "save", null, f));   // the login asks for the master password first
            } else {
                FillActivity.pending = null;
                callback.onFailure(r.optString("error"));
            }
        }).start();
    }
}
