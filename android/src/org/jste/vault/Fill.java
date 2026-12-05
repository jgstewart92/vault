package org.jste.vault;

import android.annotation.TargetApi;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.IntentSender;
import android.os.Build;
import android.service.autofill.Dataset;
import android.service.autofill.FillResponse;
import android.service.autofill.SaveInfo;
import android.view.autofill.AutofillId;
import android.view.autofill.AutofillValue;
import android.widget.RemoteViews;
import java.util.concurrent.atomic.AtomicInteger;
import org.json.JSONArray;
import org.json.JSONObject;

/** What the autofill list offers for a form: the matching logins, a search of the whole vault, or an unlock first. */
@TargetApi(26)
final class Fill {
    private Fill() {}
    private static final AtomicInteger requests = new AtomicInteger(1);
    static final int MOST = 20;   /* a chosen limit: logins listed under a field at most */

    static RemoteViews row(Context c, String title, String sub) {
        RemoteViews v = new RemoteViews(c.getPackageName(), R.layout.fill_row);
        v.setTextViewText(R.id.title, title);
        v.setTextViewText(R.id.sub, sub == null ? "" : sub);
        return v;
    }

    /** An intent the system starts when a locked entry is chosen: FillActivity in one of its modes. */
    static IntentSender ask(Context c, String mode, String id, Form f) {
        Intent i = new Intent(c, FillActivity.class).putExtra("mode", mode).putExtra("id", id).putExtra("uri", f.uri());
        int flags = PendingIntent.FLAG_CANCEL_CURRENT | (Build.VERSION.SDK_INT >= 31 ? PendingIntent.FLAG_MUTABLE : 0);
        return PendingIntent.getActivity(c, requests.getAndIncrement(), i, flags).getIntentSender();
    }

    static SaveInfo saveInfo(Form f) {
        if (f.password == null) return null;
        int type = SaveInfo.SAVE_DATA_TYPE_PASSWORD | (f.user != null ? SaveInfo.SAVE_DATA_TYPE_USERNAME : 0);
        SaveInfo.Builder s = new SaveInfo.Builder(type, new AutofillId[] {f.password});
        if (f.user != null) s.setOptionalIds(new AutofillId[] {f.user});
        return s.build();
    }

    /** A login's values for the form; null when it has nothing for the form's fields. The master password only for a re-prompt item. */
    static Dataset dataset(Context c, Form f, JSONObject item, String master) {
        JSONObject v = Native.call("fill", "id", item.optString("id"), "master", master);
        if (!v.optBoolean("ok")) return null;
        String user = v.isNull("username") ? "" : v.optString("username"), pass = v.isNull("password") ? "" : v.optString("password");
        RemoteViews p = row(c, item.optString("name"), user);
        Dataset.Builder d = new Dataset.Builder(p);
        boolean any = false;
        if (f.user != null && !user.isEmpty()) { d.setValue(f.user, AutofillValue.forText(user), p); any = true; }
        if (f.password != null && !pass.isEmpty()) { d.setValue(f.password, AutofillValue.forText(pass), p); any = true; }
        return any ? d.build() : null;
    }

    /** An entry whose values come after FillActivity has asked something (the master password again, or a search). */
    private static Dataset later(Context c, Form f, String title, String sub, String mode, String id) {
        RemoteViews p = row(c, title, sub);
        Dataset.Builder d = new Dataset.Builder(p);
        for (AutofillId x : f.ids()) d.setValue(x, null, p);
        d.setAuthentication(ask(c, mode, id, f));
        return d.build();
    }

    static FillResponse response(Context c, Form f) {
        FillResponse.Builder b = new FillResponse.Builder();
        SaveInfo save = saveInfo(f);
        if (save != null) b.setSaveInfo(save);
        if (!Native.unlocked()) {
            b.setAuthentication(f.ids(), ask(c, "unlock", null, f), row(c, "Vault is locked", "Unlock to fill"));
            return b.build();
        }
        JSONObject m = Native.call("match", "url", f.uri());
        JSONArray items = m.optJSONArray("items");
        int n = 0;
        for (int i = 0; items != null && i < items.length() && n < MOST; i++) {
            JSONObject it = items.optJSONObject(i);
            if (it == null) continue;
            Dataset d = it.optBoolean("reprompt")
                ? later(c, f, it.optString("name"), it.optString("username") + " · asks for the master password", "again", it.optString("id"))
                : dataset(c, f, it, null);
            if (d != null) { b.addDataset(d); n++; }
        }
        b.addDataset(later(c, f, "Vault", n == 0 ? "No login for this " + (f.uri().startsWith("androidapp:") ? "app" : "site") + ": search" : "Search the vault", "pick", null));
        return b.build();
    }
}
