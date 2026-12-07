package org.jste.vault;

/** Where a file saved through Android's document picker lands (pure: tested on the computer by setup_check.sh).
 *  Elsewhere: removable storage (a volume other than "primary": an SD card or USB stick, which leaves with its owner)
 *  and Google Drive. Every other provider counts as this phone: an app cannot tell whether another app's provider keeps
 *  its files on the phone, and a copy wrongly called "elsewhere" would hide that the phone holds the last one. */
final class Places {
    static boolean onThisPhone(String authority, String documentId) {
        if (authority == null) return false;
        switch (authority) {
            case "com.android.providers.downloads.documents":
            case "com.android.providers.media.documents":
            case "com.termux.documents":
                return true;
            case "com.android.externalstorage.documents":
                return documentId != null && documentId.startsWith("primary:");
            case "com.google.android.apps.docs.storage":
                return false;
            default:
                return true;
        }
    }
}
