package com.ironsuite.core.api;

import com.ironsuite.core.HttpRequestResponse;
import com.ironsuite.core.ScannerEngine;
import com.ironsuite.core.net.IronHttpClient;
import com.ironsuite.ui.Theme;
import org.fife.ui.rsyntaxtextarea.RSyntaxTextArea;
import org.fife.ui.rsyntaxtextarea.SyntaxConstants;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * API Testing panel — import OpenAPI/Swagger/Postman specs, browse endpoints, send requests,
 * probe parameters, and passively scan every endpoint.
 * <p>
 * All network work happens on background threads ({@link SwingWorker}); the EDT only ever
 * renders results. Every running job snapshots the spec, credentials and endpoint list at
 * start-up, so an operator who re-imports a spec or edits the Auth tab mid-run cannot change
 * what a job in flight is doing. Each job is cancellable through the Stop button.
 */
public class ApiTestingPanel extends JPanel {

    final DefaultTableModel endpointModel;
    final JTextArea summaryArea;
    final RSyntaxTextArea requestArea;
    private final RSyntaxTextArea responseArea;
    private final JComboBox<String> authTypeCombo;
    private final JTextField tokenField;
    private final JTextField headerNameField;
    private final JTextField usernameField;
    private final JPasswordField passwordField;
    final JProgressBar progressBar;
    final JButton stopButton;
    final JButton sendButton;
    final JButton fuzzAll;
    final JButton scanAll;

    private final ApiImporter importer = new ApiImporter();
    private final IronHttpClient httpClient = new IronHttpClient();
    private final ScannerEngine scanner = new ScannerEngine();

    private ApiImporter.ApiSpec currentSpec;
    /** Endpoints in table-row order, kept alongside the model so selection maps to the record. */
    private final List<ApiImporter.ApiEndpoint> endpoints = new ArrayList<>();
    /** The endpoint table; package-private so a test can drive its selection listener. */
    final JTable endpointTable;
    /** The request currently shown in the Request tab, sent verbatim by the Send button. */
    private HttpRequestResponse currentRequest;
    private SwingWorker<?, ?> currentWorker;

    public ApiTestingPanel() {
        setLayout(new BorderLayout(0, 4));
        setBackground(Theme.BG_DARK);

        // Header
        JPanel header = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 6));
        header.setBackground(Theme.BG_PANEL);
        header.add(Theme.createHeaderLabel("🔌 API Testing"));

        JButton importSwagger = Theme.createStyledButton("Import OpenAPI/Swagger");
        importSwagger.addActionListener(e -> importSpec("openapi"));
        header.add(importSwagger);

        JButton importPostman = Theme.createStyledButton("Import Postman");
        importPostman.addActionListener(e -> importSpec("postman"));
        header.add(importPostman);

        sendButton = Theme.createStyledButton("Send");
        sendButton.setToolTipText("Send the request shown in the Request tab");
        sendButton.addActionListener(e -> sendSelected());
        header.add(sendButton);

        fuzzAll = Theme.createStyledButton("Fuzz All Endpoints");
        fuzzAll.addActionListener(e -> fuzzAll());
        header.add(fuzzAll);

        scanAll = Theme.createStyledButton("Scan All Endpoints");
        scanAll.addActionListener(e -> scanAll());
        header.add(scanAll);

        stopButton = Theme.createStyledButton("Stop");
        stopButton.setToolTipText("Cancel the running send, fuzz or scan");
        stopButton.setEnabled(false);
        stopButton.addActionListener(e -> stopCurrentJob());
        header.add(stopButton);

        progressBar = new JProgressBar();
        progressBar.setStringPainted(true);
        progressBar.setString("Idle");
        progressBar.setPreferredSize(new Dimension(160, 24));
        header.add(progressBar);

        add(header, BorderLayout.NORTH);

        // Main content
        JSplitPane mainSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT);
        mainSplit.setBackground(Theme.BG_DARK);

        // Left: endpoint list
        String[] cols = {"Method", "Path", "Summary", "Tags"};
        endpointModel = new DefaultTableModel(cols, 0) {
            public boolean isCellEditable(int r, int c) { return false; }
        };
        endpointTable = new JTable(endpointModel);
        endpointTable.setBackground(Theme.BG_DARK);
        endpointTable.setForeground(Theme.TEXT_PRIMARY);
        endpointTable.setSelectionBackground(Theme.HIGHLIGHT);
        endpointTable.setRowHeight(24);
        endpointTable.setFont(Theme.getDefaultFont(12));
        endpointTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        endpointTable.getColumnModel().getColumn(0).setPreferredWidth(60);
        endpointTable.getColumnModel().getColumn(1).setPreferredWidth(200);
        endpointTable.getColumnModel().getColumn(2).setPreferredWidth(200);
        endpointTable.getColumnModel().getColumn(3).setPreferredWidth(100);
        // Selecting an endpoint builds the request the operator will send.
        endpointTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                showRequest(endpointTable.getSelectedRow());
            }
        });
        mainSplit.setLeftComponent(Theme.createStyledScrollPane(endpointTable));

        // Right: request editor + response
        JTabbedPane rightTabs = Theme.createStyledTabbedPane();

        // Summary tab
        summaryArea = new JTextArea(
                "Import an API specification to begin testing.\n\nSupported formats:\n"
                        + "• OpenAPI / Swagger 2.0 & 3.x (JSON and YAML)\n"
                        + "• Postman Collection v2.1 (JSON)\n\n"
                        + "Select an endpoint to build its request, then Send. Fuzz substitutes a "
                        + "probe marker into every parameter; Scan sends each request and runs the "
                        + "passive checks on the response.");
        summaryArea.setEditable(false);
        summaryArea.setBackground(Theme.BG_DARK);
        summaryArea.setForeground(Theme.TEXT_PRIMARY);
        summaryArea.setFont(Theme.getMonoFont(13));
        rightTabs.addTab("Summary", Theme.createStyledScrollPane(summaryArea));

        // Request tab
        requestArea = Theme.createSyntaxTextArea();
        requestArea.setSyntaxEditingStyle(SyntaxConstants.SYNTAX_STYLE_JSON);
        rightTabs.addTab("Request", Theme.createRTextScrollPane(requestArea));

        // Response tab
        responseArea = Theme.createSyntaxTextArea();
        responseArea.setSyntaxEditingStyle(SyntaxConstants.SYNTAX_STYLE_JSON);
        rightTabs.addTab("Response", Theme.createRTextScrollPane(responseArea));

        // Auth tab
        JPanel authPanel = new JPanel(new GridLayout(5, 2, 6, 6));
        authPanel.setBackground(Theme.BG_DARK);
        authPanel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        authPanel.add(label("Auth Type:"));
        authTypeCombo = new JComboBox<>(
                new String[]{"None", "Bearer Token", "API Key", "Basic Auth", "OAuth 2.0"});
        authPanel.add(authTypeCombo);
        authPanel.add(label("Token/Key:"));
        tokenField = new JTextField();
        tokenField.setFont(Theme.getMonoFont(12));
        authPanel.add(tokenField);
        authPanel.add(label("Header Name:"));
        headerNameField = new JTextField("Authorization");
        headerNameField.setFont(Theme.getMonoFont(12));
        authPanel.add(headerNameField);
        authPanel.add(label("Username:"));
        usernameField = new JTextField();
        usernameField.setFont(Theme.getMonoFont(12));
        authPanel.add(usernameField);
        authPanel.add(label("Password:"));
        passwordField = new JPasswordField();
        authPanel.add(passwordField);
        rightTabs.addTab("Authentication", authPanel);

        mainSplit.setRightComponent(rightTabs);
        mainSplit.setDividerLocation(400);
        add(mainSplit, BorderLayout.CENTER);
    }

    // ──────────────────────────────── Import ────────────────────────────────

    private void importSpec(String type) {
        JFileChooser fc = new JFileChooser();
        if ("postman".equals(type)) {
            fc.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter(
                    "Postman Collection (JSON)", "json"));
        } else {
            // OpenAPI specs are published in YAML as often as JSON; accept both by extension and
            // let the importer detect the actual format from the content.
            fc.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter(
                    "API specification (JSON / YAML)", "json", "yaml", "yml"));
        }
        if (fc.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }

        File file = fc.getSelectedFile();
        try {
            currentSpec = "postman".equals(type)
                    ? importer.importPostmanCollection(file)
                    : importer.importOpenApi(file);
        } catch (Exception e) {
            // A parse failure is expected for a file the operator picked by mistake; report the
            // reason rather than letting the panel sit silently with an empty table.
            showError("Import error", "Could not read " + file.getName() + ":\n" + e.getMessage());
            return;
        }

        if (currentSpec == null || currentSpec.endpoints().isEmpty()) {
            showInfo("Import", "No endpoints were found in " + file.getName()
                    + ". The file may not be a recognised API specification.");
            return;
        }

        loadSpec(currentSpec);
        showInfo("Import Success", "Imported " + endpoints.size() + " endpoints from: "
                + currentSpec.title());
    }

    /**
     * Populates the endpoint table and summary from an imported spec. Package-private so tests can
     * drive the panel without a file chooser; the import path delegates here after reading the file
     * and reports the outcome itself. This method deliberately shows no dialog, so it is safe to
     * call on the EDT from a test.
     */
    void loadSpec(ApiImporter.ApiSpec spec) {
        currentSpec = spec;
        endpoints.clear();
        endpoints.addAll(spec.endpoints());
        endpointModel.setRowCount(0);
        for (ApiImporter.ApiEndpoint ep : endpoints) {
            endpointModel.addRow(new Object[]{
                    ep.method(), ep.path(), ep.summary(), String.join(", ", ep.tags())
            });
        }
        summaryArea.setText(importer.summarize(spec));
        responseArea.setText("");
        requestArea.setText("");
        currentRequest = null;
    }

    // ──────────────────────────────── Request ────────────────────────────────

    /** Builds the request for the selected endpoint and shows it, ready to send. */
    private void showRequest(int row) {
        if (row < 0 || row >= endpoints.size()) {
            return;
        }
        // Building a request touches no network, so it can stay on the EDT.
        currentRequest = importer.generateRequest(currentSpec, endpoints.get(row), currentAuth());
        requestArea.setText(renderRequest(currentRequest));
        requestArea.setCaretPosition(0);
    }

    private static String renderRequest(HttpRequestResponse request) {
        StringBuilder sb = new StringBuilder();
        sb.append(request.getMethod() != null ? request.getMethod() : "GET")
                .append(' ').append(request.getUrl()).append("\n\n");
        Map<String, List<String>> headers = request.getRequestHeaders();
        if (headers != null) {
            for (var entry : headers.entrySet()) {
                for (String value : entry.getValue()) {
                    sb.append(entry.getKey()).append(": ").append(value).append('\n');
                }
            }
        }
        byte[] body = request.getRequestBody();
        if (body != null && body.length > 0) {
            sb.append("\n").append(new String(body, StandardCharsets.UTF_8));
        }
        return sb.toString();
    }

    /** Reads the Auth tab into the credentials the importer applies to generated requests. */
    private ApiImporter.AuthConfig currentAuth() {
        return new ApiImporter.AuthConfig(
                (String) authTypeCombo.getSelectedItem(),
                tokenField.getText(),
                headerNameField.getText(),
                usernameField.getText(),
                new String(passwordField.getPassword()));
    }

    // ──────────────────────────────── Send ────────────────────────────────

    private void sendSelected() {
        if (currentRequest == null) {
            showInfo("Send", "Select an endpoint first so there is a request to send.");
            return;
        }
        // Copy so the displayed request is not mutated by the exchange that comes back.
        HttpRequestResponse toSend = currentRequest.copy();
        startJob("Sending " + toSend.getMethod() + " " + toSend.getUrl(), new SendJob(toSend));
    }

    /**
     * One send. The client returns a synthetic status-0 response on transport failure, so the
     * operator always sees an explanation in the Response tab rather than an exception dialog.
     */
    private class SendJob extends SwingWorker<HttpRequestResponse, Void> {
        private final HttpRequestResponse request;

        SendJob(HttpRequestResponse request) {
            this.request = request;
        }

        @Override
        protected HttpRequestResponse doInBackground() {
            return httpClient.send(request);
        }

        @Override
        protected void done() {
            finishJob();
            try {
                renderResponse(get());
            } catch (Exception e) {
                responseArea.setText("Send failed: " + e.getMessage());
            }
        }
    }

    // ──────────────────────────────── Fuzz ────────────────────────────────

    private void fuzzAll() {
        if (requireSpec()) {
            return;
        }
        startJob("Fuzzing " + endpoints.size() + " endpoints",
                new FuzzJob(currentSpec, currentAuth()));
    }

    /**
     * Sends one request per endpoint per payload and reports where the marker survived the
     * round trip. Strictly sequential: a probe batch that fires concurrently is far more likely
     * to trip rate limiting than to find anything.
     */
    private class FuzzJob extends SwingWorker<String, Progress> {
        private final ApiImporter.ApiSpec spec;
        private final ApiImporter.AuthConfig auth;

        FuzzJob(ApiImporter.ApiSpec spec, ApiImporter.AuthConfig auth) {
            this.spec = spec;
            this.auth = auth;
        }

        @Override
        protected String doInBackground() {
            // The marker is what the scanner's reflection and disclosure checks hunt for.
            List<HttpRequestResponse> probes = importer.generateProbeRequests(
                    spec, auth, List.of("<probe-marker>"));
            StringBuilder report = new StringBuilder();
            report.append("Fuzzing ").append(probes.size()).append(" requests\n\n");

            for (int i = 0; i < probes.size(); i++) {
                if (isCancelled()) {
                    report.append("\n— fuzzing stopped by the operator —\n");
                    break;
                }
                HttpRequestResponse probe = probes.get(i);
                HttpRequestResponse exchange = httpClient.send(probe);
                int status = exchange.getStatusCode();
                boolean reflected = exchange.getResponseBody() != null
                        && new String(exchange.getResponseBody(), StandardCharsets.UTF_8)
                                .contains("<probe-marker>");

                report.append(String.format("%-6s %-60s -> %d%s%n",
                        probe.getMethod(), exchange.getUrl(), status,
                        reflected ? "  ** MARKER REFLECTED **" : ""));

                // Report as we go rather than after the batch, which can be long.
                publish(new Progress(i + 1, probes.size(),
                        reflected ? exchange.getUrl() + " reflected the probe marker"
                                : exchange.getUrl() + " -> " + status));
            }
            return report.toString();
        }

        @Override
        protected void process(List<Progress> chunks) {
            Progress last = chunks.get(chunks.size() - 1);
            progressBar.setValue(last.done() * 100 / Math.max(1, last.total()));
            responseArea.setText(last.note());
        }

        @Override
        protected void done() {
            finishJob();
            try {
                responseArea.setText(get());
            } catch (Exception e) {
                responseArea.setText("Fuzzing failed: " + e.getMessage());
            }
        }
    }

    // ──────────────────────────────── Scan ────────────────────────────────

    private void scanAll() {
        if (requireSpec()) {
            return;
        }
        startJob("Scanning " + endpoints.size() + " endpoints",
                new ScanJob(currentSpec, currentAuth(), List.copyOf(endpoints)));
    }

    /**
     * Sends each endpoint's generated request and runs the passive checks on the exchange that
     * comes back. Passive checks only read traffic the operator has chosen to generate, which is
     * why this path sends a single request per endpoint rather than the payload matrix an active
     * scan would.
     */
    private class ScanJob extends SwingWorker<String, Progress> {
        private final ApiImporter.ApiSpec spec;
        private final ApiImporter.AuthConfig auth;
        private final List<ApiImporter.ApiEndpoint> jobs;
        private final List<ScannerEngine.ScanIssue> issues = new ArrayList<>();

        ScanJob(ApiImporter.ApiSpec spec, ApiImporter.AuthConfig auth,
                List<ApiImporter.ApiEndpoint> jobs) {
            this.spec = spec;
            this.auth = auth;
            this.jobs = jobs;
        }

        @Override
        protected String doInBackground() {
            StringBuilder report = new StringBuilder();
            for (int i = 0; i < jobs.size(); i++) {
                if (isCancelled()) {
                    report.append("\n— scan stopped by the operator —\n");
                    break;
                }
                ApiImporter.ApiEndpoint endpoint = jobs.get(i);
                HttpRequestResponse exchange = httpClient.send(
                        importer.generateRequest(spec, endpoint, auth));
                // scanPassive reads the exchange only; it issues no traffic of its own.
                List<ScannerEngine.ScanIssue> found = scanner.scanPassive(exchange);
                issues.addAll(found);

                report.append(String.format("%-6s %-55s -> %d, %d issue(s)%n",
                        endpoint.method(), endpoint.path(), exchange.getStatusCode(), found.size()));
                for (ScannerEngine.ScanIssue issue : found) {
                    report.append("    [").append(issue.getSeverity()).append("] ")
                            .append(issue.getName()).append(" — ").append(issue.getUrl())
                            .append('\n');
                }
                publish(new Progress(i + 1, jobs.size(),
                        endpoint.method() + " " + endpoint.path() + ": " + found.size()
                                + " issue(s), last status " + exchange.getStatusCode()));
            }
            report.append("\nTotal issues: ").append(issues.size()).append('\n');
            return report.toString();
        }

        @Override
        protected void process(List<Progress> chunks) {
            Progress last = chunks.get(chunks.size() - 1);
            progressBar.setValue(last.done() * 100 / Math.max(1, last.total()));
            responseArea.setText(last.note());
        }

        @Override
        protected void done() {
            finishJob();
            try {
                responseArea.setText(get());
                if (!issues.isEmpty()) {
                    summaryArea.setText(importer.summarize(spec) + "\n"
                            + "Passive scan found " + issues.size() + " issue(s) across "
                            + jobs.size() + " endpoints. See the Response tab.");
                }
            } catch (Exception e) {
                responseArea.setText("Scan failed: " + e.getMessage());
            }
        }
    }

    // ──────────────────────────────── Job plumbing ────────────────────────────────

    private record Progress(int done, int total, String note) {}

    /**
     * Runs a job off the EDT with the Stop button armed. {@code done()} always calls
     * {@link #finishJob()}, so the panel cannot be left with disabled buttons after a job that
     * threw, was cancelled, or succeeded.
     */
    private void startJob(String label, SwingWorker<?, ?> worker) {
        stopCurrentJob();
        currentWorker = worker;
        progressBar.setValue(0);
        progressBar.setString(label);
        stopButton.setEnabled(true);
        sendButton.setEnabled(false);
        fuzzAll.setEnabled(false);
        scanAll.setEnabled(false);
        worker.execute();
    }

    private void finishJob() {
        currentWorker = null;
        stopButton.setEnabled(false);
        sendButton.setEnabled(true);
        fuzzAll.setEnabled(true);
        scanAll.setEnabled(true);
        progressBar.setString("Idle");
        progressBar.setValue(0);
    }

    private void stopCurrentJob() {
        if (currentWorker != null && !currentWorker.isDone()) {
            currentWorker.cancel(true);
        }
        finishJob();
    }

    private boolean requireSpec() {
        if (currentSpec == null || endpoints.isEmpty()) {
            showInfo("Nothing to do", "Import an API specification first.");
            return true;
        }
        return false;
    }

    private void renderResponse(HttpRequestResponse exchange) {
        StringBuilder sb = new StringBuilder();
        sb.append(exchange.getStatusCode()).append(' ')
                .append(exchange.getStatusReason() != null ? exchange.getStatusReason() : "")
                .append("\n\n");
        Map<String, List<String>> headers = exchange.getResponseHeaders();
        if (headers != null) {
            for (var entry : headers.entrySet()) {
                for (String value : entry.getValue()) {
                    sb.append(entry.getKey()).append(": ").append(value).append('\n');
                }
            }
        }
        byte[] body = exchange.getResponseBody();
        if (body != null && body.length > 0) {
            sb.append("\n").append(new String(body, StandardCharsets.UTF_8));
        }
        responseArea.setText(sb.toString());
        responseArea.setCaretPosition(0);
    }

    private void showError(String title, String message) {
        JOptionPane.showMessageDialog(this, message, title, JOptionPane.ERROR_MESSAGE);
    }

    private void showInfo(String title, String message) {
        JOptionPane.showMessageDialog(this, message, title, JOptionPane.INFORMATION_MESSAGE);
    }

    private JLabel label(String t) {
        JLabel l = new JLabel(t);
        l.setForeground(Theme.TEXT_SECONDARY);
        l.setFont(Theme.getDefaultFont(12));
        return l;
    }
}
