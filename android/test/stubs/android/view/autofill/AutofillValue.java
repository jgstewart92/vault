package android.view.autofill;
public final class AutofillValue {
    private final CharSequence t; private AutofillValue(CharSequence t) { this.t = t; }
    public static AutofillValue forText(CharSequence t) { return new AutofillValue(t); }
    public boolean isText() { return true; } public CharSequence getTextValue() { return t; }
}
