package android.view.inputmethod;
import java.util.List;
/* A stand-in: the input methods a device lists as enabled, given by the check (null: the list itself missing). */
public class InputMethodManager {
    private final List<InputMethodInfo> enabled;
    public InputMethodManager(List<InputMethodInfo> enabled) { this.enabled = enabled; }
    public List<InputMethodInfo> getEnabledInputMethodList() { return enabled; }
}
