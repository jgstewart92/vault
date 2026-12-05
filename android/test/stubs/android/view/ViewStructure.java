package android.view;
import android.util.Pair;
import java.util.List;
public abstract class ViewStructure {
    public abstract static class HtmlInfo {
        public abstract String getTag();
        public abstract List<Pair<String, String>> getAttributes();
    }
}
