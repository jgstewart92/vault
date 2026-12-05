package org.jste.vault.testform;

import android.app.Activity;
import android.os.Bundle;
import android.text.InputType;
import android.view.autofill.AutofillManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

/** A test-only sign-in form for vault's autofill checks: no autofill hints, only input types, as many apps are. Sign in
    shows what the fields hold and commits the form (the system then offers to save it). */
public final class FormActivity extends Activity {
    @Override protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setPadding(32, 32, 32, 32);
        EditText user = new EditText(this), pass = new EditText(this);
        user.setHint("Email");
        user.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS);
        pass.setHint("Password");
        pass.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        Button go = new Button(this);
        go.setText("Sign in");
        TextView out = new TextView(this);
        go.setOnClickListener(v -> {
            out.setText("signed in: " + user.getText() + " / " + pass.getText());
            AutofillManager am = getSystemService(AutofillManager.class);
            if (am != null) am.commit();
        });
        l.addView(user);
        l.addView(pass);
        l.addView(go);
        l.addView(out);
        setContentView(l);
    }
}
