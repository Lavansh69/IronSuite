package com.ironsuite.extensions;

import com.ironsuite.core.ScannerEngine;
import com.ironsuite.core.net.IronHttpClient;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Owner of the extension subsystem: creates the {@link ExtensionLoader}, persists the operator's
 * trust decisions, wires the real {@link ExtensionAPI.ExtensionContext}, and feeds the Extender
 * panel's output log.
 * <p>
 * Constructed once at startup by the UI bootstrap and handed to {@code ExtenderPanel}; the panel
 * never creates its own loader, so there is exactly one place extension JARs can enter the
 * process.
 */
public class ExtensionService {

    private static final Logger LOG = Logger.getLogger(ExtensionService.class.getName());
    private static final String APPROVALS_FILE = "extension_approvals.json";
    private static final String EXTENSIONS_DIR = "extensions";

    private final ExtensionLoader loader;
    private final ExtensionTrustStore trustStore;
    private final ExtensionOutputLog outputLog;
    private final Path configDir;
    private final Path extensionsDir;
    private final IronSuiteExtensionContext context;
    private final OperatorApprovalTrustPolicy.ApprovalPrompt approvalPrompt;

    public ExtensionService(ScannerEngine scannerEngine,
                            IronHttpClient httpClient,
                            Path configDir,
                            OperatorApprovalTrustPolicy.ApprovalPrompt approvalPrompt) {
        this.configDir = configDir != null ? configDir : defaultConfigDir();
        this.extensionsDir = this.configDir.resolve(EXTENSIONS_DIR);
        this.outputLog = new ExtensionOutputLog();
        this.trustStore = new ExtensionTrustStore(this.configDir.resolve(APPROVALS_FILE));
        this.approvalPrompt = approvalPrompt;
        this.loader = new ExtensionLoader();

        this.context = new IronSuiteExtensionContext(scannerEngine, httpClient, outputLog, loader,
                "extension");
        this.loader.setContext(context);
        this.loader.setTrustPolicy(new OperatorApprovalTrustPolicy(trustStore, approvalPrompt));
        this.loader.addListener(new ExtensionLoader.ExtensionLoadListener() {
            @Override
            public void onExtensionLoaded(ExtensionLoader.LoadedExtension ext) {
                outputLog.info("extender", "Loaded " + ext.getName() + " v" + ext.getVersion()
                        + " (" + ext.getSourceFile().getName() + ", sha256=" + shortSha(ext) + ")");
            }

            @Override
            public void onExtensionUnloaded(ExtensionLoader.LoadedExtension ext) {
                // Withdraw its scanner checks too: a closed class loader must keep contributing
                // findings to no scan.
                context.unregisterChecks(ext.getSourceFile().getName());
                outputLog.info("extender", "Unloaded " + ext.getName());
            }

            @Override
            public void onExtensionError(String filename, String error) {
                outputLog.error("extender", filename + ": " + error);
            }
        });
    }

    private static String shortSha(ExtensionLoader.LoadedExtension ext) {
        String sha = ext.getSha256();
        return sha != null && sha.length() > 12 ? sha.substring(0, 12) : (sha != null ? sha : "?");
    }

    /** Default configuration directory: {@code ~/.ironsuite}. */
    public static Path defaultConfigDir() {
        String home = System.getProperty("user.home", ".");
        return Path.of(home, ".ironsuite");
    }

    /**
     * Loads every JAR already placed in the extensions directory, honouring stored approvals.
     * Call once at startup.
     */
    public void start() {
        try {
            Files.createDirectories(configDir);
            Files.createDirectories(extensionsDir);
        } catch (Exception e) {
            LOG.log(Level.WARNING, "Could not create extension directories under " + configDir, e);
            outputLog.error("extender", "Extension directory unavailable: " + e.getMessage());
            return;
        }
        outputLog.info("extender", "Loading extensions from " + extensionsDir);
        // Load through loadExtension(File) rather than the loader directly, so each JAR's log
        // lines and registered checks are attributed to that JAR — otherwise everything loaded
        // at startup lands under the generic "extension" label and cannot be unregistered.
        File[] jars = extensionsDir.toFile().listFiles((dir, name) -> name.endsWith(".jar"));
        List<ExtensionLoader.LoadedExtension> loaded = new ArrayList<>();
        if (jars != null) {
            for (File jar : jars) {
                ExtensionLoader.LoadedExtension ext = loadExtension(jar);
                if (ext != null) loaded.add(ext);
            }
        }
        int active = (int) loaded.stream().filter(ExtensionLoader.LoadedExtension::isActive).count();
        outputLog.info("extender", "Startup complete: " + active + " of " + loaded.size()
                + " extension(s) active");
    }

    /** Unloads every extension; call at shutdown. */
    public void stop() {
        loader.unloadAll();
    }

    /**
     * Loads one JAR, asking the operator for approval if its fingerprint is not already stored.
     */
    public ExtensionLoader.LoadedExtension loadExtension(File jarFile) {
        if (jarFile == null) return null;
        context.setLogSource(jarFile.getName());
        return loader.loadExtension(jarFile);
    }

    public boolean unloadExtension(ExtensionLoader.LoadedExtension ext) {
        if (ext == null) return false;
        context.setLogSource(ext.getSourceFile().getName());
        return loader.unloadExtension(ext);
    }

    public ExtensionLoader.LoadedExtension reloadExtension(ExtensionLoader.LoadedExtension ext) {
        if (ext == null) return null;
        context.setLogSource(ext.getSourceFile().getName());
        return loader.reloadExtension(ext);
    }

    /** The directory an operator drops extension JARs into. */
    public Path getExtensionsDir() {
        return extensionsDir;
    }

    public ExtensionLoader getLoader() {
        return loader;
    }

    public ExtensionTrustStore getTrustStore() {
        return trustStore;
    }

    public ExtensionOutputLog getOutputLog() {
        return outputLog;
    }
}
