package android.app.assist;
import android.content.ComponentName;
import android.view.ViewStructure.HtmlInfo;
import android.view.autofill.AutofillId;
import android.view.autofill.AutofillValue;
import java.util.ArrayList;
import java.util.List;
/* A stand-in holding what Android's AssistStructure reports for one window: the package that drew it and its views as
   that app described them (ViewStructure.setWebDomain, setAutofillHints, setInputType, ...: all set by the app itself). */
public class AssistStructure {
    private final ComponentName activity; private final WindowNode window;
    public AssistStructure(ComponentName activity, ViewNode root) { this.activity = activity; this.window = new WindowNode(root); }
    public ComponentName getActivityComponent() { return activity; }
    public int getWindowNodeCount() { return 1; }
    public WindowNode getWindowNodeAt(int i) { return window; }
    public static class WindowNode {
        private final ViewNode root; WindowNode(ViewNode r) { root = r; }
        public ViewNode getRootViewNode() { return root; }
    }
    public static class ViewNode {
        public String webDomain, webScheme, idEntry, hint; public String[] hints; public int inputType;
        public AutofillId id; public AutofillValue value; public final List<ViewNode> kids = new ArrayList<>();
        public String getWebDomain() { return webDomain; } public String getWebScheme() { return webScheme; }
        public AutofillId getAutofillId() { return id; } public int getAutofillType() { return id == null ? 0 : 1; }
        public int getVisibility() { return 0; } public int getChildCount() { return kids.size(); }
        public ViewNode getChildAt(int i) { return kids.get(i); } public AutofillValue getAutofillValue() { return value; }
        public CharSequence getText() { return null; } public String[] getAutofillHints() { return hints; }
        public int getInputType() { return inputType; } public HtmlInfo getHtmlInfo() { return null; }
        public String getIdEntry() { return idEntry; } public String getHint() { return hint; }
    }
}
