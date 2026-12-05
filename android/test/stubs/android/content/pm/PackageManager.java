package android.content.pm;
/* A stand-in: only what Form.signer names, so Form.java compiles off a phone. form_check.sh never calls it. */
public abstract class PackageManager {
    public static final int CERT_INPUT_SHA256 = 1, GET_SIGNATURES = 64;
    public static class NameNotFoundException extends Exception { }
    public abstract boolean hasSigningCertificate(String packageName, byte[] certificate, int type);
    public abstract PackageInfo getPackageInfo(String packageName, int flags) throws NameNotFoundException;
}
