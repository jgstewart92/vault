package org.jste.vault;

import android.content.BroadcastReceiver;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;

/** Clip's alarm: the 30 s clear of a copied secret when the app's own timer is gone with its process. Not exported. */
public final class ClipClear extends BroadcastReceiver {
    @Override public void onReceive(Context c, Intent i) {
        ClipboardManager cm = (ClipboardManager) c.getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null) Clip.clear(cm, null, i.getLongExtra("stamp", 0));
    }
}
