package android.content;
/* A stand-in: only what Ui.noKeyboard names, so keyboard_check.sh can run it off a phone. */
public abstract class Context {
    public static final String INPUT_METHOD_SERVICE = "input_method";
    public abstract Object getSystemService(String name);
}
