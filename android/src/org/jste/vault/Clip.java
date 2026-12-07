package org.jste.vault;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.PersistableBundle;
import android.os.SystemClock;

/** Copies marked sensitive (Android 13 shows no preview of them), cleared after 30 s unless something else was copied
    since. "Ours" is told by the clip's own time stamp (Android 8 and up), else by its text. The clear is a
    timer in the app and, from Android 8, an alarm as well, so it happens if the app's process is gone by then (the
    alarm may come some minutes late: Android batches them). Android 10 and up let an app in the background read
    nothing of the clipboard: there the clear cannot tell whose the clip is and clears it (THREATS.md). */
final class Clip {
    private Clip() {}
    private static final Handler later = new Handler(Looper.getMainLooper());
    static final int SECONDS = 30;   /* a chosen value: Bitwarden's default is 1 minute; the desktop vault uses 30 s */
    private static String lastOurs;
    private static long lastStamp;

    static void copy(Context c, String label, String text, boolean secret) {
        ClipboardManager cm = (ClipboardManager) c.getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm == null || text == null) return;
        ClipData clip = ClipData.newPlainText(label, text);
        if (secret) {
            PersistableBundle extras = new PersistableBundle();
            extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
            clip.getDescription().setExtras(extras);
        }
        cm.setPrimaryClip(clip);
        later.removeCallbacksAndMessages(null);
        if (!secret) { lastOurs = null; lastStamp = 0; return; }
        long stamp = stamp(cm);
        lastOurs = text;
        lastStamp = stamp;
        AlarmManager am = (AlarmManager) c.getSystemService(Context.ALARM_SERVICE);
        if (am != null && Build.VERSION.SDK_INT >= 26 && stamp != 0)   // before Android 8 a clip has no time stamp
            am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, SystemClock.elapsedRealtime() + SECONDS * 1000L,
                                    alarm(c, stamp, PendingIntent.FLAG_UPDATE_CURRENT));
        later.postDelayed(() -> {
            clear(cm, text, stamp);
            unalarm(c);
            if (lastStamp == stamp) { lastOurs = null; lastStamp = 0; }
        }, SECONDS * 1000L);
    }

    /** Clears any sensitive copy we made right now (e.g. on vault lock), without touching anything copied since. */
    static void clearNow(Context c) {
        later.removeCallbacksAndMessages(null);
        unalarm(c);
        String ours = lastOurs;
        long stamp = lastStamp;
        lastOurs = null;
        lastStamp = 0;
        if (ours == null && stamp == 0) return;
        ClipboardManager cm = (ClipboardManager) c.getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null) clear(cm, ours, stamp);
    }

    /** The time stamp Android gave the clip now on the clipboard (Android 8 and up; 0 where none can be read). */
    private static long stamp(ClipboardManager cm) {
        if (Build.VERSION.SDK_INT < 26) return 0;
        try {
            ClipDescription d = cm.getPrimaryClipDescription();
            return d == null ? 0 : d.getTimestamp();
        } catch (RuntimeException e) {
            return 0;
        }
    }

    /** The clear as an alarm, for when the app's process is gone. */
    private static PendingIntent alarm(Context c, long stamp, int flags) {
        return PendingIntent.getBroadcast(c, 0, new Intent(c, ClipClear.class).putExtra("stamp", stamp), flags | PendingIntent.FLAG_IMMUTABLE);
    }

    private static void unalarm(Context c) {
        AlarmManager am = (AlarmManager) c.getSystemService(Context.ALARM_SERVICE);
        PendingIntent p = alarm(c, 0, PendingIntent.FLAG_NO_CREATE);
        if (am != null && p != null) { am.cancel(p); p.cancel(); }
    }

    /** The self-test's clipboard check: a sample copied marked sensitive, then cleared as it is after 30 s; whatever was
     *  on the clipboard is put back. Null when all held, else what did not. */
    static String selftest(Context c) {
        ClipboardManager cm = (ClipboardManager) c.getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm == null) return "no clipboard service";
        ClipData before = null;
        try { before = cm.getPrimaryClip(); } catch (RuntimeException e) { /* not ours to read: nothing to put back */ }
        String sample = "vault self-test " + System.nanoTime();
        try {
            copy(c, "vault self-test", sample, true);
            ClipData now = cm.getPrimaryClip();
            if (now == null || now.getItemCount() == 0 || !sample.contentEquals(now.getItemAt(0).getText()))
                return "the copy did not reach the clipboard";
            PersistableBundle extras = now.getDescription().getExtras();
            if (extras == null || !extras.getBoolean("android.content.extra.IS_SENSITIVE"))
                return "the copy was not marked sensitive";
            later.removeCallbacksAndMessages(null);
            clear(cm, sample, stamp(cm));
            ClipData after = cm.getPrimaryClip();
            if (after != null && after.getItemCount() > 0 && sample.contentEquals(String.valueOf(after.getItemAt(0).getText())))
                return "the clear left the copy there";
            return null;
        } catch (RuntimeException e) {
            return "the clipboard service refused: " + e.getMessage();
        } finally {
            later.removeCallbacksAndMessages(null);
            unalarm(c);
            lastOurs = null;
            lastStamp = 0;
            try { if (before != null) cm.setPrimaryClip(before); } catch (RuntimeException e) { /* nothing more to do */ }
        }
    }

    /** Clears the clipboard if what is there is still ours: the same time stamp, else the same text (ours null: no
        text known). Where nothing of it can be read (Android 10 and up, the app in the background) it clears. */
    static void clear(ClipboardManager cm, String ours, long stamp) {
        try {
            ClipDescription d = cm.getPrimaryClipDescription();   // null: empty, or not ours to read
            if (d != null && stamp != 0 && Build.VERSION.SDK_INT >= 26) {
                if (d.getTimestamp() != stamp) return;   // copied over since
            } else if (d != null) {
                ClipData now = cm.getPrimaryClip();
                if (now != null && now.getItemCount() > 0 && (ours == null || !ours.equals(String.valueOf(now.getItemAt(0).getText())))) return;
            }
            if (Build.VERSION.SDK_INT >= 28) cm.clearPrimaryClip();
            else cm.setPrimaryClip(ClipData.newPlainText("", ""));
        } catch (RuntimeException e) {
            // the clipboard service refused: nothing more to do
        }
    }
}
