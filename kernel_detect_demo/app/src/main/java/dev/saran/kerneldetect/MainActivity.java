package dev.saran.kerneldetect;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class MainActivity extends Activity {
    private static final String TAG = "KernelDetect";

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());

    private TextView verdictPill;
    private TextView lastScan;
    private TextView summaryText;
    private TextView scanButton;
    private TextView copyButton;
    private TextView shareButton;
    private ProgressBar progress;
    private LinearLayout statsContainer;
    private LinearLayout deviceContainer;
    private LinearLayout findingsContainer;
    private LinearLayout moduleContainer;
    private LinearLayout sourcesContainer;
    private TextView rawReport;
    private LinearLayout limitationsContainer;
    private TextView engineVersion;

    private boolean scanning;
    private String lastJson;
    private JSONObject lastReport;

    private int colorBg;
    private int colorSurface;
    private int colorSurfaceHigh;
    private int colorOutline;
    private int colorTextPrimary;
    private int colorTextSecondary;
    private int colorTextMuted;
    private int colorAccent;
    private int colorCritical;
    private int colorHigh;
    private int colorMedium;
    private int colorLow;
    private int colorInfo;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        colorBg = getColor(R.color.bg);
        colorSurface = getColor(R.color.surface);
        colorSurfaceHigh = getColor(R.color.surface_high);
        colorOutline = getColor(R.color.outline);
        colorTextPrimary = getColor(R.color.text_primary);
        colorTextSecondary = getColor(R.color.text_secondary);
        colorTextMuted = getColor(R.color.text_muted);
        colorAccent = getColor(R.color.accent);
        colorCritical = getColor(R.color.critical);
        colorHigh = getColor(R.color.high);
        colorMedium = getColor(R.color.medium);
        colorLow = getColor(R.color.low);
        colorInfo = getColor(R.color.info);

        bindViews();
        applyInsets();

        scanButton.setOnClickListener(v -> runScan());
        copyButton.setOnClickListener(v -> copyReport());
        shareButton.setOnClickListener(v -> shareReport());
        engineVersion.setText("engine " + Detector.nativeEngineVersion()
                + " · schema 1 · local only");

        if (savedInstanceState != null) {
            String restored = savedInstanceState.getString("last_json");
            if (restored != null && !restored.isEmpty()) {
                lastJson = restored;
                try {
                    lastReport = new JSONObject(restored);
                    renderReport(lastReport);
                } catch (Exception ignored) {
                    // A fresh scan will replace the stale state.
                }
            }
        }

        runScan();
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        if (lastJson != null) {
            outState.putString("last_json", lastJson);
        }
    }

    @Override
    protected void onDestroy() {
        executor.shutdownNow();
        super.onDestroy();
    }

    private void bindViews() {
        verdictPill = findViewById(R.id.verdict_pill);
        lastScan = findViewById(R.id.last_scan);
        summaryText = findViewById(R.id.summary_text);
        scanButton = findViewById(R.id.btn_scan);
        copyButton = findViewById(R.id.btn_copy);
        shareButton = findViewById(R.id.btn_share);
        progress = findViewById(R.id.progress);
        statsContainer = findViewById(R.id.stats_container);
        deviceContainer = findViewById(R.id.device_container);
        findingsContainer = findViewById(R.id.findings_container);
        moduleContainer = findViewById(R.id.module_container);
        sourcesContainer = findViewById(R.id.sources_container);
        rawReport = findViewById(R.id.raw_report);
        limitationsContainer = findViewById(R.id.limitations_container);
        engineVersion = findViewById(R.id.engine_version);
    }

    @SuppressWarnings("deprecation")
    private void applyInsets() {
        final ScrollView root = findViewById(R.id.root_scroll);
        final int baseTop = dp(12);
        final int baseBottom = dp(12);
        root.setOnApplyWindowInsetsListener((view, insets) -> {
            int top;
            int bottom;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                android.graphics.Insets bars = insets.getInsets(
                        WindowInsets.Type.systemBars());
                top = bars.top;
                bottom = bars.bottom;
            } else {
                top = insets.getSystemWindowInsetTop();
                bottom = insets.getSystemWindowInsetBottom();
            }
            view.setPadding(0, top + baseTop, 0, bottom + baseBottom);
            return insets;
        });
        root.requestApplyInsets();
    }

    private void runScan() {
        if (scanning) {
            return;
        }
        scanning = true;
        setScanningState(true);

        final String filesDir = getFilesDir().getAbsolutePath();
        final int sdkInt = Build.VERSION.SDK_INT;
        final String manufacturer = safe(Build.MANUFACTURER);
        final String model = safe(Build.MODEL);
        final String device = safe(Build.DEVICE);
        final String release = safe(Build.VERSION.RELEASE);
        final String fingerprint = safe(Build.FINGERPRINT);
        final String tags = safe(Build.TAGS);
        final String patch = safe(Build.VERSION.SECURITY_PATCH);

        executor.execute(() -> {
            String json = null;
            String error = null;
            try {
                json = Detector.nativeScan(filesDir, sdkInt, manufacturer, model,
                        device, release, fingerprint, tags, patch);
            } catch (Throwable throwable) {
                Log.e(TAG, "native scan failed", throwable);
                error = throwable.getClass().getSimpleName() + ": "
                        + throwable.getMessage();
            }

            final String resultJson = json;
            final String resultError = error;
            mainHandler.post(() -> {
                scanning = false;
                setScanningState(false);
                if (resultError != null || resultJson == null
                        || resultJson.isEmpty()) {
                    showError(resultError == null
                            ? "native scan returned an empty report"
                            : resultError);
                    return;
                }
                try {
                    lastJson = resultJson;
                    lastReport = new JSONObject(resultJson);
                    writeReport(resultJson);
                    renderReport(lastReport);
                } catch (Exception exception) {
                    Log.e(TAG, "report parse failed", exception);
                    showError("report parse failed: " + exception.getMessage());
                }
            });
        });
    }

    private void setScanningState(boolean active) {
        progress.setVisibility(active ? View.VISIBLE : View.GONE);
        scanButton.setAlpha(active ? 0.45f : 1.0f);
        copyButton.setAlpha(active ? 0.45f : 1.0f);
        shareButton.setAlpha(active ? 0.45f : 1.0f);
        if (active) {
            verdictPill.setText("扫描中");
            verdictPill.setTextColor(colorTextSecondary);
            verdictPill.setBackground(pillBackground(colorSurfaceHigh));
            summaryText.setText("正在读取 procfs / sysfs / 进程视图……");
        }
    }

    private void showError(String message) {
        verdictPill.setText("扫描失败");
        verdictPill.setTextColor(colorCritical);
        verdictPill.setBackground(pillBackground(alpha(colorCritical, 0.14f)));
        summaryText.setText("扫描没有完成喵……\n" + message);
        lastScan.setText("");
        findingsContainer.removeAllViews();
        addEmptyRow(findingsContainer, "无法生成结论",
                "Native 采集失败，不能把这次结果当作干净。", colorCritical);
    }

    private void writeReport(String json) {
        try {
            File file = new File(getFilesDir(), "last_report.json");
            try (FileOutputStream output = new FileOutputStream(file)) {
                output.write(json.getBytes(StandardCharsets.UTF_8));
            }
        } catch (Exception exception) {
            Log.w(TAG, "cannot persist report", exception);
        }
    }

    private void copyReport() {
        if (lastJson == null) {
            Toast.makeText(this, "还没有可复制的报告", Toast.LENGTH_SHORT).show();
            return;
        }
        ClipboardManager manager =
                (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        manager.setPrimaryClip(ClipData.newPlainText("KernelDetect JSON", lastJson));
        Toast.makeText(this, "报告 JSON 已复制", Toast.LENGTH_SHORT).show();
    }

    private void shareReport() {
        if (lastJson == null) {
            Toast.makeText(this, "还没有可导出的报告", Toast.LENGTH_SHORT).show();
            return;
        }
        Intent intent = new Intent(Intent.ACTION_SEND);
        intent.setType("text/plain");
        intent.putExtra(Intent.EXTRA_SUBJECT, "Kernel Detect report");
        intent.putExtra(Intent.EXTRA_TEXT, lastJson);
        startActivity(Intent.createChooser(intent, "导出检测报告"));
    }

    private void renderReport(JSONObject report) {
        JSONObject verdict = report.optJSONObject("verdict");
        JSONObject platform = report.optJSONObject("platform");
        JSONObject moduleViews = report.optJSONObject("moduleViews");
        JSONObject baseline = report.optJSONObject("baseline");
        JSONObject timing = report.optJSONObject("timing");
        JSONArray findings = report.optJSONArray("findings");
        JSONArray sources = report.optJSONArray("sources");
        JSONArray limitations = report.optJSONArray("limitations");
        JSONArray advisories = report.optJSONArray("advisories");

        String level = verdict == null ? "R_UNKNOWN"
                : verdict.optString("level", "R_UNKNOWN");
        int score = verdict == null ? 0 : verdict.optInt("score", 0);
        String coverage = verdict == null ? "LOW"
                : verdict.optString("coverage", "LOW");
        String confidence = verdict == null ? "LOW"
                : verdict.optString("confidence", "LOW");
        int findingCount = findings == null ? 0 : findings.length();

        int levelColor = levelColor(level);
        verdictPill.setText(levelLabel(level) + " · " + score);
        verdictPill.setTextColor(levelColor);
        verdictPill.setBackground(pillBackground(alpha(levelColor, 0.14f)));
        summaryText.setText(summaryFor(level, findingCount, coverage));
        summaryText.setTextColor(colorTextPrimary);

        lastScan.setText("覆盖率 " + coverage + " · 置信度 " + confidence
                + " · " + report.optLong("durationMs", 0) + "ms · "
                + new SimpleDateFormat("HH:mm:ss", Locale.US)
                .format(new Date()));

        renderStats(report, findings, coverage);
        renderDevice(platform, report);
        renderFindings(findings);
        renderModules(moduleViews, baseline, timing);
        renderSources(sources);
        renderLimitations(limitations, advisories);

        String prettyReport = lastJson;
        if (lastReport != null) {
            try {
                prettyReport = lastReport.toString(2);
            } catch (Exception ignored) {
                prettyReport = lastJson;
            }
        }
        rawReport.setText(prettyReport);
        engineVersion.setText("engine " + report.optString("engineVersion", "?")
                + " · schema " + report.optInt("schemaVersion", 1)
                + " · scan " + report.optString("scanId", "?"));
    }

    private void renderStats(JSONObject report, JSONArray findings, String coverage) {
        statsContainer.removeAllViews();
        int critical = 0;
        int high = 0;
        if (findings != null) {
            for (int i = 0; i < findings.length(); i++) {
                JSONObject finding = findings.optJSONObject(i);
                if (finding == null) continue;
                String severity = finding.optString("severity", "INFO");
                if ("CRITICAL".equals(severity)) critical++;
                else if ("HIGH".equals(severity)) high++;
            }
        }
        int findingCount = findings == null ? 0 : findings.length();
        JSONArray sources = report.optJSONArray("sources");
        int sourceCount = sources == null ? 0 : sources.length();

        LinearLayout row1 = new LinearLayout(this);
        row1.setOrientation(LinearLayout.HORIZONTAL);
        row1.setLayoutParams(matchWrap());
        row1.addView(statCell("FINDINGS", String.valueOf(findingCount),
                findingCount == 0 ? colorAccent : colorHigh, 1f));
        row1.addView(statCell("CRITICAL / HIGH",
                critical + " / " + high,
                critical > 0 ? colorCritical : (high > 0 ? colorHigh : colorAccent),
                1f));
        statsContainer.addView(row1);

        LinearLayout row2 = new LinearLayout(this);
        row2.setOrientation(LinearLayout.HORIZONTAL);
        row2.setLayoutParams(matchWrap());
        row2.setPadding(0, dp(12), 0, 0);
        row2.addView(statCell("SOURCES", String.valueOf(sourceCount),
                colorTextPrimary, 1f));
        row2.addView(statCell("COVERAGE", coverage,
                "HIGH".equals(coverage) ? colorAccent
                        : ("MEDIUM".equals(coverage) ? colorMedium : colorLow),
                1f));
        statsContainer.addView(row2);
    }

    private LinearLayout statCell(String label, String value, int color, float weight) {
        LinearLayout cell = new LinearLayout(this);
        cell.setOrientation(LinearLayout.VERTICAL);
        cell.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, weight));
        TextView labelView = new TextView(this);
        labelView.setText(label);
        labelView.setTextColor(colorTextMuted);
        labelView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10);
        labelView.setLetterSpacing(0.1f);
        cell.addView(labelView);
        TextView valueView = new TextView(this);
        valueView.setText(value);
        valueView.setTextColor(color);
        valueView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 22);
        valueView.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        valueView.setPadding(0, dp(2), 0, 0);
        cell.addView(valueView);
        return cell;
    }

    private void renderDevice(JSONObject platform, JSONObject report) {
        deviceContainer.removeAllViews();
        if (platform == null) {
            addRow(deviceContainer, "platform", "unavailable");
            return;
        }
        String manufacturer = platform.optString("manufacturer", "?");
        String model = platform.optString("model", "?");
        addRow(deviceContainer, "设备", manufacturer + " " + model);
        addRow(deviceContainer, "Android",
                platform.optString("androidRelease", "?") + " / API "
                        + platform.optInt("sdkInt", 0));
        addRow(deviceContainer, "内核",
                platform.optString("kernelRelease", "?"));
        addRow(deviceContainer, "ABI", platform.optString("abi", "?"));
        addRow(deviceContainer, "Boot",
                "state=" + platform.optString("bootloaderState", "?")
                        + " · locked=" + platform.optString("flashLocked", "?")
                        + " · vbmeta=" + platform.optString("deviceState", "?"));
        addRow(deviceContainer, "SELinux",
                platform.optString("selinux", "?"));
        addRow(deviceContainer, "Build tags",
                platform.optString("buildTags", "?"));
        addRow(deviceContainer, "Security patch",
                platform.optString("securityPatch", "?"));
        addRow(deviceContainer, "Taint",
                platform.optInt("tainted", 0) + " ("
                        + platform.optString("taintFlags", "") + ")");
        JSONObject timing = report.optJSONObject("timing");
        if (timing != null) {
            addRow(deviceContainer, "fstat timing",
                    String.format(Locale.US, "%.0fns (ratio %.2f)",
                            timing.optDouble("fstatNs", 0),
                            timing.optDouble("ratioFstatFcntl", 0)));
        }
    }

    private void renderFindings(JSONArray findings) {
        findingsContainer.removeAllViews();
        if (findings == null || findings.length() == 0) {
            addEmptyRow(findingsContainer, "未发现本项目模块指纹",
                    "在当前普通 App 视角下没有命中 NeoZygisk 直接痕迹。"
                            + "这不代表设备绝对干净，仍要结合覆盖率和其他证据域。",
                    colorAccent);
            return;
        }
        for (int i = 0; i < findings.length(); i++) {
            JSONObject finding = findings.optJSONObject(i);
            if (finding == null) continue;
            addFindingRow(finding, i > 0);
        }
    }

    private void addFindingRow(JSONObject finding, boolean addDivider) {
        String id = finding.optString("id", "?");
        String severity = finding.optString("severity", "INFO");
        String confidence = finding.optString("confidence", "LOW");
        String title = finding.optString("title", "?");
        String detail = finding.optString("detail", "");
        String evidence = finding.optString("evidence", "");
        int color = severityColor(severity);

        if (addDivider) {
            View divider = new View(this);
            LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, dp(1));
            params.setMargins(0, dp(12), 0, dp(12));
            divider.setLayoutParams(params);
            divider.setBackgroundColor(colorOutline);
            findingsContainer.addView(divider);
        }

        LinearLayout block = new LinearLayout(this);
        block.setOrientation(LinearLayout.VERTICAL);
        block.setLayoutParams(matchWrap());
        block.setPadding(0, dp(4), 0, 0);
        block.setClickable(true);
        block.setFocusable(true);

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setLayoutParams(matchWrap());

        TextView pill = new TextView(this);
        pill.setText(severity);
        pill.setTextColor(color);
        pill.setTextSize(TypedValue.COMPLEX_UNIT_SP, 9);
        pill.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        pill.setLetterSpacing(0.08f);
        pill.setPadding(dp(8), dp(4), dp(8), dp(4));
        pill.setBackground(pillBackground(alpha(color, 0.14f)));
        header.addView(pill);

        TextView titleView = new TextView(this);
        titleView.setText(title);
        titleView.setTextColor(colorTextPrimary);
        titleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        titleView.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        LinearLayout.LayoutParams titleParams = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        titleParams.setMargins(dp(10), 0, 0, 0);
        header.addView(titleView, titleParams);

        TextView confidenceView = new TextView(this);
        confidenceView.setText(confidence);
        confidenceView.setTextColor(colorTextMuted);
        confidenceView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 9);
        header.addView(confidenceView);
        block.addView(header);

        TextView detailView = new TextView(this);
        detailView.setText(detail);
        detailView.setTextColor(colorTextSecondary);
        detailView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        detailView.setLineSpacing(dp(2), 1f);
        detailView.setPadding(0, dp(6), 0, 0);
        block.addView(detailView);

        if (!evidence.isEmpty()) {
            TextView evidenceView = new TextView(this);
            evidenceView.setText(evidence);
            evidenceView.setTextColor(colorTextMuted);
            evidenceView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10);
            evidenceView.setTypeface(Typeface.MONOSPACE);
            evidenceView.setLineSpacing(dp(1), 1f);
            evidenceView.setPadding(0, dp(6), 0, 0);
            block.addView(evidenceView);
        }

        block.setOnClickListener(v -> new AlertDialog.Builder(this)
                .setTitle(id + " · " + title)
                .setMessage(detail + (evidence.isEmpty() ? "" : "\n\n" + evidence))
                .setPositiveButton("关闭", null)
                .show());
        findingsContainer.addView(block);
    }

    private void renderModules(JSONObject modules, JSONObject baseline,
                               JSONObject timing) {
        moduleContainer.removeAllViews();
        if (modules == null) {
            addRow(moduleContainer, "moduleViews", "unavailable");
            return;
        }
        addRow(moduleContainer, "/proc/modules",
                String.valueOf(arrayLength(modules.optJSONArray("procModules")))
                        + " 项 · out-of-tree "
                        + modules.optInt("procOutOfTreeCount", 0));
        addRow(moduleContainer, "/sys/module",
                arrayLength(modules.optJSONArray("sysfsModules")) + " 项 · loadable "
                        + arrayLength(modules.optJSONArray("sysfsLoadableModules"))
                        + " · hidden "
                        + arrayLength(modules.optJSONArray("hiddenCandidates")));
        JSONArray hidden = modules.optJSONArray("hiddenCandidates");
        if (hidden != null && hidden.length() > 0) {
            addRow(moduleContainer, "隐藏候选", hidden.toString());
        }
        JSONArray socEntries = modules.optJSONArray("procSocInfoEntries");
        addRow(moduleContainer, "/proc/soc_info",
                socEntries == null ? "不存在" : socEntries.toString());
        JSONArray variants = modules.optJSONArray("procSocVariants");
        if (variants != null && variants.length() > 0) {
            addRow(moduleContainer, "proc 变体", variants.toString());
        }
        addRow(moduleContainer, "kallsyms",
                arrayLength(modules.optJSONArray("kallsymsModuleTags"))
                        + " module tags · "
                        + arrayLength(modules.optJSONArray("kallsymsHits"))
                        + " hits");
        addRow(moduleContainer, "mountinfo",
                modules.optInt("mountCount", 0) + " mounts · shared "
                        + modules.optInt("sharedCount", 0) + " · master "
                        + modules.optInt("masterCount", 0));
        String rootPropagation = modules.optString("rootPropagation", "");
        if (!rootPropagation.isEmpty()) {
            addRow(moduleContainer, "root propagation", rootPropagation);
        }
        JSONArray mountArtifacts = modules.optJSONArray("mountArtifacts");
        if (mountArtifacts != null && mountArtifacts.length() > 0) {
            addRow(moduleContainer, "mount artifacts", mountArtifacts.toString());
        }
        JSONArray mapHits = modules.optJSONArray("mapHits");
        if (mapHits != null && mapHits.length() > 0) {
            addRow(moduleContainer, "self maps", mapHits.toString());
        }
        JSONArray envHits = modules.optJSONArray("envHits");
        if (envHits != null && envHits.length() > 0) {
            addRow(moduleContainer, "environment", envHits.toString());
        }
        if (baseline != null) {
            addRow(moduleContainer, "local baseline",
                    baseline.optString("state", "?")
                            + " · +" + arrayLength(baseline.optJSONArray("addedModules"))
                            + " / -" + arrayLength(baseline.optJSONArray("removedModules"))
                            + " modules");
        }
        if (timing != null) {
            addRow(moduleContainer, "vfs_getattr timing",
                    String.format(Locale.US, "%.0fns · ratio %.2f · %s",
                            timing.optDouble("fstatNs", 0),
                            timing.optDouble("ratioFstatFcntl", 0),
                            timing.optBoolean("anomaly", false) ? "anomaly" : "normal"));
        }
    }

    private void renderSources(JSONArray sources) {
        sourcesContainer.removeAllViews();
        if (sources == null || sources.length() == 0) {
            addRow(sourcesContainer, "sources", "unavailable");
            return;
        }
        for (int i = 0; i < sources.length(); i++) {
            JSONObject source = sources.optJSONObject(i);
            if (source == null) continue;
            String id = source.optString("id", "?");
            String status = source.optString("status", "ERROR");
            String detail = source.optString("detail", "");
            int color = statusColor(status);
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.VERTICAL);
            row.setLayoutParams(matchWrap());
            row.setPadding(0, dp(7), 0, dp(7));

            LinearLayout top = new LinearLayout(this);
            top.setOrientation(LinearLayout.HORIZONTAL);
            top.setGravity(Gravity.CENTER_VERTICAL);
            TextView idView = new TextView(this);
            idView.setText(id);
            idView.setTextColor(colorTextPrimary);
            idView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
            idView.setTypeface(Typeface.MONOSPACE);
            top.addView(idView, new LinearLayout.LayoutParams(
                    0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            TextView statusView = new TextView(this);
            statusView.setText(status);
            statusView.setTextColor(color);
            statusView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 9);
            statusView.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
            top.addView(statusView);
            TextView metaView = new TextView(this);
            metaView.setText("  " + source.optInt("items", 0) + " · "
                    + source.optLong("durationMs", 0) + "ms");
            metaView.setTextColor(colorTextMuted);
            metaView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 9);
            top.addView(metaView);
            row.addView(top);

            if (!detail.isEmpty()) {
                TextView detailView = new TextView(this);
                detailView.setText(detail);
                detailView.setTextColor(colorTextMuted);
                detailView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10);
                detailView.setPadding(0, dp(2), 0, 0);
                row.addView(detailView);
            }
            sourcesContainer.addView(row);
        }
    }

    private void renderLimitations(JSONArray limitations, JSONArray advisories) {
        limitationsContainer.removeAllViews();
        if (limitations != null) {
            for (int i = 0; i < limitations.length(); i++) {
                addBullet(limitationsContainer, limitations.optString(i));
            }
        }
        if (advisories != null && advisories.length() > 0) {
            TextView header = new TextView(this);
            header.setText("补充说明");
            header.setTextColor(colorTextSecondary);
            header.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10);
            header.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
            header.setPadding(0, dp(12), 0, dp(4));
            limitationsContainer.addView(header);
            for (int i = 0; i < advisories.length(); i++) {
                addBullet(limitationsContainer, advisories.optString(i));
            }
        }
    }

    private void addBullet(LinearLayout container, String text) {
        if (text == null || text.isEmpty()) return;
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setLayoutParams(matchWrap());
        TextView dot = new TextView(this);
        dot.setText("•");
        dot.setTextColor(colorAccent);
        dot.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        dot.setPadding(0, 0, dp(8), 0);
        row.addView(dot);
        TextView value = new TextView(this);
        value.setText(text);
        value.setTextColor(colorTextSecondary);
        value.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        value.setLineSpacing(dp(2), 1f);
        row.addView(value, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        container.addView(row);
    }

    private void addRow(LinearLayout container, String label, String value) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setLayoutParams(matchWrap());
        row.setPadding(0, dp(4), 0, dp(4));
        TextView labelView = new TextView(this);
        labelView.setText(label);
        labelView.setTextColor(colorTextMuted);
        labelView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        row.addView(labelView, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.38f));
        TextView valueView = new TextView(this);
        valueView.setText(value == null ? "" : value);
        valueView.setTextColor(colorTextPrimary);
        valueView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        valueView.setTextIsSelectable(true);
        row.addView(valueView, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.62f));
        container.addView(row);
    }

    private void addEmptyRow(LinearLayout container, String title, String detail,
                             int color) {
        LinearLayout block = new LinearLayout(this);
        block.setOrientation(LinearLayout.VERTICAL);
        block.setLayoutParams(matchWrap());
        block.setPadding(0, dp(4), 0, dp(4));
        TextView titleView = new TextView(this);
        titleView.setText(title);
        titleView.setTextColor(color);
        titleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        titleView.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        block.addView(titleView);
        TextView detailView = new TextView(this);
        detailView.setText(detail);
        detailView.setTextColor(colorTextSecondary);
        detailView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        detailView.setPadding(0, dp(4), 0, 0);
        block.addView(detailView);
        container.addView(block);
    }

    private int arrayLength(JSONArray array) {
        return array == null ? 0 : array.length();
    }

    private LinearLayout.LayoutParams matchWrap() {
        return new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
    }

    private int dp(int value) {
        return Math.round(TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, value,
                getResources().getDisplayMetrics()));
    }

    private int alpha(int color, float factor) {
        int a = Math.round(Color.alpha(color) * factor);
        return Color.argb(a, Color.red(color), Color.green(color), Color.blue(color));
    }

    private GradientDrawable pillBackground(int color) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setColor(color);
        drawable.setCornerRadius(dp(999));
        return drawable;
    }

    private int severityColor(String severity) {
        switch (severity) {
            case "CRITICAL": return colorCritical;
            case "HIGH": return colorHigh;
            case "MEDIUM": return colorMedium;
            case "LOW": return colorLow;
            default: return colorInfo;
        }
    }

    private int levelColor(String level) {
        switch (level) {
            case "R4_CRITICAL": return colorCritical;
            case "R3_HIGH": return colorHigh;
            case "R2_MEDIUM": return colorMedium;
            case "R1_LOW": return colorLow;
            case "R0_NORMAL": return colorAccent;
            default: return colorInfo;
        }
    }

    private String levelLabel(String level) {
        switch (level) {
            case "R4_CRITICAL": return "R4 严重";
            case "R3_HIGH": return "R3 高";
            case "R2_MEDIUM": return "R2 中";
            case "R1_LOW": return "R1 低";
            case "R0_NORMAL": return "R0 正常";
            default: return "未知";
        }
    }

    private String summaryFor(String level, int findings, String coverage) {
        switch (level) {
            case "R4_CRITICAL":
                return "发现本项目的内核模块直接指纹喵。"
                        + "这不是普通 Root 环境信号，而是 NeoZygisk 内核侧痕迹；"
                        + "建议立即进入复核，但不要把单次本地结果当作最终封禁依据。";
            case "R3_HIGH":
                return "发现隐藏内核模块或强旁证喵。"
                        + "当前 App 视角已经能看到不一致的 proc/sysfs/taint/mount 证据，"
                        + "需要结合固件基线和独立完整性证明复核。";
            case "R2_MEDIUM":
                return "发现多项环境异常喵。"
                        + "它们可能是厂商驱动、工程机或 OTA 过渡造成的，"
                        + "建议提高复查频率，不要仅凭这一页下结论。";
            case "R1_LOW":
                return "只有弱环境信号喵。"
                        + "可能来自工程机、调试构建或厂商实现差异，"
                        + "暂不构成内核模块结论。";
            case "R0_NORMAL":
                return "关键数据源可读，未发现本项目模块指纹喵。"
                        + "这只能说明当前用户态视图没有命中，"
                        + "不能证明设备绝对干净或不存在 KPM。";
            default:
                return "关键数据源不可读，不能判断为干净喵。"
                        + "覆盖率 " + coverage + "，共 " + findings
                        + " 条发现；请把未知状态当作未知处理。";
        }
    }

    private int statusColor(String status) {
        switch (status) {
            case "READ_OK": return colorAccent;
            case "READ_PARTIAL": return colorMedium;
            case "DENIED": return colorHigh;
            case "MISSING": return colorTextMuted;
            case "PARSE_ERROR": return colorHigh;
            case "TIMEOUT": return colorMedium;
            case "UNSUPPORTED": return colorTextMuted;
            default: return colorCritical;
        }
    }

    private String safe(String value) {
        return value == null ? "" : value;
    }
}
