package com.jibon.urlinspector;

import android.app.Activity;
import android.os.Bundle;
import android.widget.Button;
import android.widget.EditText;
import android.widget.TextView;

import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends Activity {

    private final ExecutorService executor = Executors.newSingleThreadExecutor();

    private static final String[] SHORTENERS = {
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rb.gy"
    };

    private static final String[] SUSPICIOUS_WORDS = {
        "login", "verify", "update", "secure", "account", "wallet", "bonus", "free"
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        EditText urlInput = findViewById(R.id.urlInput);
        Button inspectBtn = findViewById(R.id.inspectBtn);
        TextView resultOutput = findViewById(R.id.resultOutput);

        inspectBtn.setOnClickListener(v -> {
            String raw = urlInput.getText().toString().trim();
            if (raw.isEmpty()) {
                resultOutput.setText("Please enter a URL first.");
                return;
            }
            if (!raw.startsWith("http://") && !raw.startsWith("https://")) {
                raw = "https://" + raw;
            }

            final String targetUrl = raw;
            inspectBtn.setEnabled(false);
            resultOutput.setText("Tracing redirects...\n");

            executor.execute(() -> {
                String report = traceUrl(targetUrl);
                runOnUiThread(() -> {
                    resultOutput.setText(report);
                    inspectBtn.setEnabled(true);
                });
            });
        });
    }

    private String traceUrl(String startUrl) {
        StringBuilder sb = new StringBuilder();
        List<String> visitedHosts = new ArrayList<>();
        String current = startUrl;
        int riskScore = 0;
        List<String> flags = new ArrayList<>();

        for (int hop = 1; hop <= 8; hop++) {
            HttpURLConnection conn = null;
            try {
                URL url = new URL(current);
                String host = url.getHost() == null ? "" : url.getHost().toLowerCase(Locale.ROOT);
                visitedHosts.add(host);

                if ("http".equalsIgnoreCase(url.getProtocol())) {
                    riskScore += 15;
                    flags.add("Cleartext HTTP hop (" + host + ")");
                }
                if (host.matches("\\d+\\.\\d+\\.\\d+\\.\\d+")) {
                    riskScore += 30;
                    flags.add("Direct IP address host (" + host + ")");
                }
                for (String s : SHORTENERS) {
                    if (host.equals(s) || host.endsWith("." + s)) {
                        riskScore += 20;
                        flags.add("URL shortener detected (" + host + ")");
                    }
                }
                String lowerUrl = current.toLowerCase(Locale.ROOT);
                int wordHits = 0;
                for (String w : SUSPICIOUS_WORDS) {
                    if (lowerUrl.contains(w)) wordHits++;
                }
                if (wordHits >= 2) {
                    riskScore += 20;
                    flags.add("Multiple lure keywords in URL");
                }

                conn = (HttpURLConnection) url.openConnection();
                conn.setRequestMethod("HEAD");
                conn.setInstanceFollowRedirects(false);
                conn.setConnectTimeout(8000);
                conn.setReadTimeout(8000);
                conn.setRequestProperty("User-Agent", "UrlInspector/1.0");

                int code = conn.getResponseCode();
                String location = conn.getHeaderField("Location");
                String server = conn.getHeaderField("Server");

                sb.append("Hop ").append(hop).append(": ").append(code).append(" -> ").append(current).append("\n");
                if (server != null) sb.append("  Server: ").append(server).append("\n");
                if (location != null) sb.append("  Location: ").append(location).append("\n");

                if (code >= 300 && code < 400 && location != null) {
                    URI base = URI.create(current);
                    current = base.resolve(location).toString();
                } else {
                    break;
                }
            } catch (Exception e) {
                sb.append("Hop ").append(hop).append(" ERROR: ").append(e.getMessage()).append("\n");
                break;
            } finally {
                if (conn != null) conn.disconnect();
            }
        }

        if (visitedHosts.size() >= 3) {
            riskScore += 15;
            flags.add("Long redirect chain (" + visitedHosts.size() + " hops)");
        }

        String verdict = riskScore >= 50 ? "HIGH RISK" : (riskScore >= 25 ? "MEDIUM RISK" : "LOW RISK");
        StringBuilder finalReport = new StringBuilder();
        finalReport.append("VERDICT: ").append(verdict).append(" (Score: ").append(riskScore).append(")\n");
        if (!flags.isEmpty()) {
            finalReport.append("Flags:\n");
            for (String f : flags) finalReport.append("  - ").append(f).append("\n");
        }
        finalReport.append("\n--- Trace ---\n").append(sb);
        return finalReport.toString();
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        executor.shutdownNow();
    }
}
