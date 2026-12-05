package android.view.inputmethod;
/* A stand-in: one input method (a keyboard app), by its id. */
public final class InputMethodInfo {
    private final String id;
    public InputMethodInfo(String id) { this.id = id; }
    public String getId() { return id; }
}
