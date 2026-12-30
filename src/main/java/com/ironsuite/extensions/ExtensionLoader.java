package com.ironsuite.extensions;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.Manifest;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Dynamic extension loader that discovers and manages IronSuite extensions.
 * Extensions are loaded from JAR files containing classes that implement ExtensionAPI.
 * <p>
 * <b>Security model.</b> Loading an extension executes third-party code inside the
 * IronSuite process, so this loader is deliberately conservative:
 * <ul>
 *   <li>No JAR is instantiated until an {@link ExtensionTrustPolicy} approves it. The
 *       default policy denies everything, so code never runs without an explicit
 *       operator decision.</li>
 *   <li>Every candidate JAR is identified by SHA-256 so approval is bound to exact
 *       bytes rather than a filename.</li>
 *   <li>Class scanning uses {@code Class.forName(name, false, loader)} so static
 *       initialisers do not run merely because a JAR was inspected.</li>
 *   <li>The preferred entry point is the {@code IronSuite-Extension-Class} manifest
 *       attribute, which avoids loading every class in the archive.</li>
 * </ul>
 */
public class ExtensionLoader {

    private static final Logger LOG = Logger.getLogger(ExtensionLoader.class.getName());

    /** Manifest attribute naming the extension entry-point class. */
    public static final String ENTRY_CLASS_ATTRIBUTE = "IronSuite-Extension-Class";

    /**
     * Decides whether a specific extension JAR may be executed.
     * <p>
     * Implementations must obtain a real operator decision (or consult a stored
     * allow-list). Returning true causes third-party code to run in-process.
     */
    public interface ExtensionTrustPolicy {
        /**
         * @param jarFile        the candidate JAR
         * @param sha256         lowercase hex SHA-256 of the JAR's bytes
         * @param entryClassName the class that would be instantiated
         * @return true to permit loading and execution
         */
        boolean isTrusted(File jarFile, String sha256, String entryClassName);
    }

    /**
     * Default policy: refuse everything and explain why. Secure by default — the
     * application must install a policy that asks the operator.
     */
    public static final ExtensionTrustPolicy DENY_ALL = (jarFile, sha256, entryClassName) -> {
        LOG.warning("Refusing to load extension " + jarFile.getName() + " (class " + entryClassName
                + ", sha256=" + sha256 + "): no extension trust policy has been configured. "
                + "Install an ExtensionTrustPolicy that obtains explicit operator approval.");
        return false;
    };

    /**
     * Build a policy that only permits JARs whose SHA-256 appears in the given set.
     *
     * @param approvedSha256 lowercase hex SHA-256 fingerprints the operator approved
     * @return a fingerprint allow-list policy
     */
    public static ExtensionTrustPolicy allowFingerprints(Set<String> approvedSha256) {
        Set<String> approved = approvedSha256 == null ? Set.of() : Set.copyOf(approvedSha256);
        return (jarFile, sha256, entryClassName) -> {
            boolean ok = approved.contains(sha256);
            if (!ok) {
                LOG.warning("Extension " + jarFile.getName() + " rejected: sha256=" + sha256
                        + " is not in the approved fingerprint list.");
            }
            return ok;
        };
    }

    /**
     * Represents a loaded extension with its metadata and lifecycle state.
     */
    public static class LoadedExtension {
        private final ExtensionAPI extension;
        private final File sourceFile;
        private final URLClassLoader classLoader;
        private final String sha256;
        private boolean active;
        private final long loadTime;
        private String errorMessage;

        LoadedExtension(ExtensionAPI extension, File sourceFile, URLClassLoader classLoader, String sha256) {
            this.extension = extension;
            this.sourceFile = sourceFile;
            this.classLoader = classLoader;
            this.sha256 = sha256;
            this.active = false;
            this.loadTime = System.currentTimeMillis();
        }

        public ExtensionAPI getExtension() { return extension; }
        public File getSourceFile() { return sourceFile; }
        public boolean isActive() { return active; }
        public long getLoadTime() { return loadTime; }
        public String getErrorMessage() { return errorMessage; }

        /** Lowercase hex SHA-256 of the JAR this extension was loaded from. */
        public String getSha256() { return sha256; }

        public String getName() {
            try {
                ExtensionAPI.ExtensionInfo info = extension.getInfo();
                return info != null ? info.getName() : sourceFile.getName();
            } catch (Exception e) {
                return sourceFile.getName();
            }
        }

        public String getVersion() {
            try {
                ExtensionAPI.ExtensionInfo info = extension.getInfo();
                return info != null ? info.getVersion() : "unknown";
            } catch (Exception e) {
                return "unknown";
            }
        }

        public String getAuthor() {
            try {
                ExtensionAPI.ExtensionInfo info = extension.getInfo();
                return info != null ? info.getAuthor() : "unknown";
            } catch (Exception e) {
                return "unknown";
            }
        }

        public String getDescription() {
            try {
                ExtensionAPI.ExtensionInfo info = extension.getInfo();
                return info != null ? info.getDescription() : "";
            } catch (Exception e) {
                return "";
            }
        }
    }

    /**
     * Listener for extension lifecycle events.
     */
    public interface ExtensionLoadListener {
        void onExtensionLoaded(LoadedExtension ext);
        void onExtensionUnloaded(LoadedExtension ext);
        void onExtensionError(String filename, String error);
    }

    private final List<LoadedExtension> extensions = new CopyOnWriteArrayList<>();
    private final List<ExtensionLoadListener> listeners = new CopyOnWriteArrayList<>();
    private ExtensionAPI.ExtensionContext context;
    private volatile ExtensionTrustPolicy trustPolicy = DENY_ALL;

    public ExtensionLoader() {}

    /**
     * Sets the extension context that will be passed to all loaded extensions.
     */
    public void setContext(ExtensionAPI.ExtensionContext context) {
        this.context = context;
    }

    /**
     * Install the policy that decides whether an extension JAR may be executed.
     * Passing null restores the secure default ({@link #DENY_ALL}).
     */
    public void setTrustPolicy(ExtensionTrustPolicy policy) {
        this.trustPolicy = policy != null ? policy : DENY_ALL;
    }

    public ExtensionTrustPolicy getTrustPolicy() {
        return trustPolicy;
    }

    /**
     * Compute the lowercase hex SHA-256 of a file's contents.
     */
    public static String sha256(File file) throws IOException {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            try (InputStream in = Files.newInputStream(file.toPath())) {
                byte[] buffer = new byte[8192];
                int read;
                while ((read = in.read(buffer)) != -1) {
                    digest.update(buffer, 0, read);
                }
            }
            return HexFormat.of().formatHex(digest.digest());
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IOException("SHA-256 unavailable", e);
        }
    }

    /**
     * Loads an extension from a JAR file, subject to the configured trust policy.
     * <p>
     * The entry-point class is taken from the {@code IronSuite-Extension-Class}
     * manifest attribute when present; otherwise the JAR is scanned without running
     * static initialisers. No class is instantiated until the trust policy approves
     * the JAR's SHA-256.
     */
    public LoadedExtension loadExtension(File jarFile) {
        if (jarFile == null || !jarFile.isFile() || !jarFile.getName().endsWith(".jar")) {
            notifyError(jarFile == null ? "(null)" : jarFile.getName(),
                    "File does not exist or is not a JAR file");
            return null;
        }

        // Check if already loaded
        for (LoadedExtension ext : extensions) {
            if (ext.getSourceFile().equals(jarFile)) {
                notifyError(jarFile.getName(), "Extension already loaded");
                return null;
            }
        }

        String fingerprint;
        try {
            fingerprint = sha256(jarFile);
        } catch (IOException e) {
            notifyError(jarFile.getName(), "Could not fingerprint JAR: " + e.getMessage());
            return null;
        }

        URLClassLoader classLoader = null;
        try {
            URL jarUrl = jarFile.toURI().toURL();
            classLoader = new URLClassLoader(new URL[]{jarUrl}, this.getClass().getClassLoader());

            // Resolve the entry-point class WITHOUT initialising it.
            String entryClassName = findEntryClassName(jarFile, classLoader);
            if (entryClassName == null) {
                closeQuietly(classLoader);
                notifyError(jarFile.getName(), "No classes implementing ExtensionAPI found in JAR");
                return null;
            }

            // Consent gate: third-party code must be approved before it runs.
            if (!trustPolicy.isTrusted(jarFile, fingerprint, entryClassName)) {
                closeQuietly(classLoader);
                notifyError(jarFile.getName(),
                        "Not loaded: extension was not approved (sha256=" + fingerprint + ")");
                return null;
            }

            // Approved — now it is safe to initialise and instantiate.
            Class<?> extClass = Class.forName(entryClassName, true, classLoader);
            ExtensionAPI extInstance = (ExtensionAPI) extClass.getDeclaredConstructor().newInstance();

            LoadedExtension loaded = new LoadedExtension(extInstance, jarFile, classLoader, fingerprint);

            // Initialize the extension
            try {
                if (context != null) {
                    extInstance.initialize(context);
                }
                loaded.active = true;
            } catch (Exception e) {
                loaded.errorMessage = "Initialization failed: " + e.getMessage();
                loaded.active = false;
                LOG.log(Level.WARNING, "Extension init failed for " + jarFile.getName(), e);
            }

            extensions.add(loaded);
            notifyLoaded(loaded);

            LOG.info("Loaded extension: " + loaded.getName() + " v" + loaded.getVersion()
                    + " (sha256=" + fingerprint + ")");
            return loaded;

        } catch (Exception e) {
            // Never leak the class loader when any step above fails.
            closeQuietly(classLoader);
            LOG.log(Level.WARNING, "Failed to load extension " + jarFile.getName(), e);
            notifyError(jarFile.getName(), "Failed to load: " + e);
            return null;
        }
    }

    private static void closeQuietly(URLClassLoader loader) {
        if (loader == null) return;
        try {
            loader.close();
        } catch (IOException e) {
            LOG.log(Level.FINE, "ClassLoader close failed", e);
        }
    }

    /**
     * Determine the extension entry-point class name.
     * <p>
     * Prefers the {@code IronSuite-Extension-Class} manifest attribute so only the
     * declared class is examined. Falls back to scanning the archive. In both cases
     * classes are resolved with initialisation disabled, so inspecting a JAR does not
     * execute any of its code.
     */
    private String findEntryClassName(File jarFile, ClassLoader classLoader) throws IOException {
        try (JarFile jar = new JarFile(jarFile)) {
            Manifest manifest = jar.getManifest();
            if (manifest != null) {
                String declared = manifest.getMainAttributes().getValue(ENTRY_CLASS_ATTRIBUTE);
                if (declared != null && !declared.isBlank()) {
                    String candidate = declared.trim();
                    if (isExtensionClass(candidate, classLoader)) {
                        return candidate;
                    }
                    LOG.warning("Manifest " + ENTRY_CLASS_ATTRIBUTE + "=" + candidate
                            + " does not implement ExtensionAPI; falling back to scan.");
                }
            }

            var entries = jar.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                String name = entry.getName();
                if (name.endsWith(".class") && !name.contains("$")) {
                    String className = name.substring(0, name.length() - ".class".length())
                            .replace('/', '.');
                    if (isExtensionClass(className, classLoader)) {
                        return className;
                    }
                }
            }
        }
        return null;
    }

    /**
     * Test whether a class implements ExtensionAPI without initialising it.
     */
    private boolean isExtensionClass(String className, ClassLoader classLoader) {
        try {
            // initialize=false: resolving the type must not run static initialisers.
            Class<?> cls = Class.forName(className, false, classLoader);
            return ExtensionAPI.class.isAssignableFrom(cls)
                    && !cls.isInterface()
                    && !java.lang.reflect.Modifier.isAbstract(cls.getModifiers());
        } catch (ClassNotFoundException | LinkageError e) {
            // LinkageError covers NoClassDefFoundError/UnsupportedClassVersionError:
            // a JAR we cannot even resolve is simply not a usable extension.
            return false;
        }
    }

    /**
     * Unloads an extension and releases its resources.
     */
    public boolean unloadExtension(LoadedExtension ext) {
        if (!extensions.contains(ext)) return false;

        try {
            ext.extension.shutdown();
        } catch (Exception e) {
            LOG.log(Level.WARNING, "Shutdown error for " + ext.getName(), e);
        }

        ext.active = false;

        try {
            if (ext.classLoader != null) {
                ext.classLoader.close();
            }
        } catch (IOException e) {
            LOG.log(Level.FINE, "ClassLoader close error for " + ext.getName(), e);
        }

        extensions.remove(ext);
        notifyUnloaded(ext);

        LOG.info("Unloaded: " + ext.getName());
        return true;
    }

    /**
     * Reloads an extension (unload + load from same JAR).
     */
    public LoadedExtension reloadExtension(LoadedExtension ext) {
        File sourceFile = ext.getSourceFile();
        unloadExtension(ext);
        return loadExtension(sourceFile);
    }

    /**
     * Loads all JAR extensions from a directory.
     */
    public List<LoadedExtension> loadFromDirectory(File directory) {
        List<LoadedExtension> loaded = new ArrayList<>();
        if (!directory.isDirectory()) return loaded;

        File[] jars = directory.listFiles((dir, name) -> name.endsWith(".jar"));
        if (jars != null) {
            for (File jar : jars) {
                LoadedExtension ext = loadExtension(jar);
                if (ext != null) loaded.add(ext);
            }
        }
        return loaded;
    }

    /**
     * Unloads all loaded extensions.
     */
    public void unloadAll() {
        for (LoadedExtension ext : new ArrayList<>(extensions)) {
            unloadExtension(ext);
        }
    }

    // Getters
    public List<LoadedExtension> getExtensions() {
        return Collections.unmodifiableList(extensions);
    }

    public List<LoadedExtension> getActiveExtensions() {
        return extensions.stream().filter(LoadedExtension::isActive).toList();
    }

    public int getExtensionCount() { return extensions.size(); }

    // Listener management
    public void addListener(ExtensionLoadListener listener) {
        if (listener != null) listeners.add(listener);
    }

    public void removeListener(ExtensionLoadListener listener) {
        listeners.remove(listener);
    }

    private void notifyLoaded(LoadedExtension ext) {
        for (ExtensionLoadListener l : listeners) {
            try { l.onExtensionLoaded(ext); } catch (Exception e) { logListenerFailure(l, "onExtensionLoaded", e); }
        }
    }

    private void notifyUnloaded(LoadedExtension ext) {
        for (ExtensionLoadListener l : listeners) {
            try { l.onExtensionUnloaded(ext); } catch (Exception e) { logListenerFailure(l, "onExtensionUnloaded", e); }
        }
    }

    private void notifyError(String filename, String error) {
        for (ExtensionLoadListener l : listeners) {
            try { l.onExtensionError(filename, error); } catch (Exception e) { logListenerFailure(l, "onExtensionError", e); }
        }
    }

    /**
     * A misbehaving listener must not break extension loading, but ignoring the failure silently
     * hides bugs. Log it and carry on with the remaining listeners.
     */
    private static void logListenerFailure(ExtensionLoadListener l, String callback, Exception e) {
        LOG.log(Level.WARNING, "Extension listener " + l.getClass().getName()
                + " threw from " + callback, e);
    }
}
