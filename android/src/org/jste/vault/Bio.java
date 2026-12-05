package org.jste.vault;

import android.annotation.TargetApi;
import android.app.Activity;
import android.content.Context;
import android.content.pm.PackageManager;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.CancellationSignal;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyStore;
import java.util.function.Consumer;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Fingerprint unlock, as the iPhone app's Face ID: the open vault's key (the session's "key") kept sealed by a key in
    Android's Keystore that only the phone's strong biometric opens, once for each use, and that Android drops when the
    phone's fingerprints change. Android 9 and up. */
@TargetApi(28)
final class Bio {
    interface Got { void with(String key, String why); }   // the key, or null and why
    private interface Asked { void with(Cipher cipher, String why); }

    static final String CANCELLED = "cancelled";
    private static final String ALIAS = "vault-fingerprint";
    private static final int IV = 12;

    private Bio() {}

    private static File file(Context c) { return new File(c.getNoBackupFilesDir(), "fingerprint.key"); }

    /** Android 9 and up with a strong biometric enrolled. */
    static boolean can(Context c) {
        if (Build.VERSION.SDK_INT < 28) return false;
        if (Build.VERSION.SDK_INT >= 30) {
            BiometricManager m = c.getSystemService(BiometricManager.class);
            return m != null && m.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS;
        }
        if (Build.VERSION.SDK_INT == 29) {
            BiometricManager m = c.getSystemService(BiometricManager.class);
            return m != null && m.canAuthenticate() == BiometricManager.BIOMETRIC_SUCCESS;
        }
        return c.getPackageManager().hasSystemFeature(PackageManager.FEATURE_FINGERPRINT);
    }

    static boolean on(Context c) { return file(c).exists(); }

    static void forget(Context c) {
        file(c).delete();
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            ks.deleteEntry(ALIAS);
        } catch (Exception e) { /* nothing was kept */ }
    }

    private static SecretKey newKey() throws Exception {
        KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true);
        if (Build.VERSION.SDK_INT >= 30) b.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG);
        KeyGenerator g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        g.init(b.build());
        return g.generateKey();
    }

    private static SecretKey oldKey() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        return (SecretKey) ks.getKey(ALIAS, null);
    }

    /** Seals `hex` behind the fingerprint: `then` gets null once it is kept, else why not. */
    static void keep(Activity a, String hex, Consumer<String> then) {
        Cipher c;
        try {
            forget(a);
            c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, newKey());
        } catch (Exception e) { then.accept(String.valueOf(e.getMessage())); return; }
        ask(a, "Turn on fingerprint unlock", c, (done, why) -> {
            if (done == null) { forget(a); then.accept(why); return; }
            File f = file(a), part = new File(f.getPath() + ".new");
            try (FileOutputStream out = new FileOutputStream(part)) {
                byte[] sealed = done.doFinal(hex.getBytes(StandardCharsets.US_ASCII));
                out.write(done.getIV());
                out.write(sealed);
                out.getFD().sync();
            } catch (Exception e) { part.delete(); forget(a); then.accept(String.valueOf(e.getMessage())); return; }
            if (!part.renameTo(f)) { part.delete(); forget(a); then.accept("could not save it"); return; }
            then.accept(null);
        });
    }

    /** The kept key, once the fingerprint matches. */
    static void open(Activity a, String title, Got then) {
        byte[] all;
        try { all = Files.readAllBytes(file(a).toPath()); } catch (Exception e) { then.with(null, "nothing is kept"); return; }
        if (all.length <= IV) { forget(a); then.with(null, "nothing is kept"); return; }
        Cipher c;
        try {
            c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, oldKey(), new GCMParameterSpec(128, all, 0, IV));
        } catch (KeyPermanentlyInvalidatedException e) {
            forget(a);
            then.with(null, "the fingerprints on this phone changed, so fingerprint unlock was turned off. Unlock with the "
                + "master password, then turn it on again in the menu.");
            return;
        } catch (Exception e) { then.with(null, String.valueOf(e.getMessage())); return; }
        ask(a, title, c, (done, why) -> {
            if (done == null) { then.with(null, why); return; }
            try { then.with(new String(done.doFinal(all, IV, all.length - IV), StandardCharsets.US_ASCII), null); }
            catch (Exception e) { then.with(null, String.valueOf(e.getMessage())); }
        });
    }

    private static void ask(Activity a, String title, Cipher c, Asked then) {
        boolean[] answered = {false};
        Asked once = (cipher, why) -> { if (!answered[0]) { answered[0] = true; then.with(cipher, why); } };
        BiometricPrompt.Builder b = new BiometricPrompt.Builder(a).setTitle(title)
            .setNegativeButton("Use the master password", a.getMainExecutor(), (d, w) -> once.with(null, CANCELLED));
        if (Build.VERSION.SDK_INT >= 30) b.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG);
        b.build().authenticate(new BiometricPrompt.CryptoObject(c), new CancellationSignal(), a.getMainExecutor(),
            new BiometricPrompt.AuthenticationCallback() {
                @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult r) {
                    once.with(r.getCryptoObject().getCipher(), null);
                }
                @Override public void onAuthenticationError(int code, CharSequence why) {
                    once.with(null, code == BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED
                        || code == BiometricPrompt.BIOMETRIC_ERROR_CANCELED ? CANCELLED : String.valueOf(why));
                }
            });
    }
}
