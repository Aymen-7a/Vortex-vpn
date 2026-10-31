package com.github.vortexvpn.ui;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.os.Bundle;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.EdgeToEdge;
import androidx.annotation.NonNull;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import java.util.List;

import com.github.vortexvpn.R;
import com.github.vortexvpn.tunnel.VortexLogManager;

public class LogActivity extends AppCompatActivity implements VortexLogManager.LogListener {

    private ScrollView scrollLogs;
    private TextView textLogs;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        BlackBackground.apply(this);
        EdgeToEdge.enable(this);
        setContentView(R.layout.activity_log);

        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.main), (v, insets) -> {
            Insets systemBars = insets.getInsets(WindowInsetsCompat.Type.systemBars());
            v.setPadding(systemBars.left, systemBars.top, systemBars.right, systemBars.bottom);
            return insets;
        });

        if (getSupportActionBar() != null) {
            getSupportActionBar().setTitle(R.string.connection_log);
            getSupportActionBar().setDisplayHomeAsUpEnabled(true);
        }

        scrollLogs = findViewById(R.id.scroll_logs);
        textLogs = findViewById(R.id.text_logs);

        renderAllLogs();
    }

    @Override
    protected void onStart() {
        super.onStart();
        VortexLogManager.addListener(this);
        renderAllLogs();
    }

    @Override
    protected void onStop() {
        super.onStop();
        VortexLogManager.removeListener(this);
    }

    private void renderAllLogs() {
        String allText = VortexLogManager.getAllLogsAsText();
        if (allText.isEmpty()) {
            textLogs.setText(R.string.no_logs_yet);
        } else {
            textLogs.setText(allText);
            scrollLogs.post(() -> scrollLogs.fullScroll(View.FOCUS_DOWN));
        }
    }

    @Override
    public void onNewLog(String formattedLine, List<String> allLogs) {
        renderAllLogs();
    }

    @Override
    public void onLogsCleared() {
        textLogs.setText(R.string.no_logs_yet);
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        getMenuInflater().inflate(R.menu.log_activity, menu);
        return super.onCreateOptionsMenu(menu);
    }

    @Override
    public boolean onOptionsItemSelected(@NonNull MenuItem item) {
        int id = item.getItemId();
        if (id == android.R.id.home) {
            finish();
            return true;
        } else if (id == R.id.copy_logs) {
            String content = VortexLogManager.getAllLogsAsText();
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("Vortex VPN Logs", content));
                Toast.makeText(this, R.string.logs_copied, Toast.LENGTH_SHORT).show();
            }
            return true;
        } else if (id == R.id.clear_logs) {
            VortexLogManager.clear();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }
}
