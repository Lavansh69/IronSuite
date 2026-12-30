package com.ironsuite.extensions;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for extension loading, focused on the security contract: a JAR is
 * third-party code, so nothing in it may run until an operator-supplied trust
 * policy approves that exact set of bytes.
 * <p>
 * Test JARs are assembled at runtime from the compiled fixture classes on the test
 * classpath, so no binary fixtures need to be checked in.
 */
class ExtensionLoaderTest {

    private ExtensionLoader loader;
    private final List<String> errors = new ArrayList<>();

    @BeforeEach
    void setUp() {
        errors.clear();
        // Only instance-level markers are cleared here. A class-initialisation marker
        // is one-shot per JVM, so it is deliberately NOT cleared for the approved
        // fixture -- clearing it would make the assertion order-dependent.
        System.clearProperty(ApprovedTestExtension.INITIALIZE_CALLED_PROPERTY);
        System.clearProperty(ApprovedTestExtension.SHUTDOWN_CALLED_PROPERTY);
        System.clearProperty(RejectedTestExtension.CLASS_INITIALIZED_PROPERTY);

        loader = new ExtensionLoader();
        loader.addListener(new ExtensionLoader.ExtensionLoadListener() {
            @Override public void onExtensionLoaded(ExtensionLoader.LoadedExtension ext) {}
            @Override public void onExtensionUnloaded(ExtensionLoader.LoadedExtension ext) {}
            @Override public void onExtensionError(String filename, String error) {
                errors.add(filename + ": " + error);
            }
        });
    }

    @AfterEach
    void tearDown() {
        loader.unloadAll();
    }

    // ── Helpers ──

    /** Builds a JAR containing the compiled bytes of {@code entryClass}. */
    private File buildJar(Path dir, String jarName, String entryClass, boolean declareInManifest)
            throws IOException {
        File jar = dir.resolve(jarName).toFile();
        Manifest manifest = new Manifest();
        manifest.getMainAttributes().put(Attributes.Name.MANIFEST_VERSION, "1.0");
        if (declareInManifest && entryClass != null) {
            manifest.getMainAttributes().putValue(ExtensionLoader.ENTRY_CLASS_ATTRIBUTE, entryClass);
        }

        try (JarOutputStream out = new JarOutputStream(new FileOutputStream(jar), manifest)) {
            if (entryClass != null) {
                String resourcePath = entryClass.replace('.', '/') + ".class";
                out.putNextEntry(new JarEntry(resourcePath));
                out.write(classBytes(resourcePath));
                out.closeEntry();
            }
            // A non-class entry, to confirm the scanner ignores resources.
            out.putNextEntry(new JarEntry("resources/readme.txt"));
            out.write("test fixture".getBytes(StandardCharsets.UTF_8));
            out.closeEntry();
        }
        return jar;
    }

    private byte[] classBytes(String resourcePath) throws IOException {
        try (InputStream in = getClass().getClassLoader().getResourceAsStream(resourcePath)) {
            assertNotNull(in, "fixture class not on test classpath: " + resourcePath);
            return in.readAllBytes();
        }
    }

    private static String hexSha256(File file) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return HexFormat.of().formatHex(md.digest(Files.readAllBytes(file.toPath())));
    }

    // ── Trust gating ──

    @Test
    void defaultPolicyRefusesToLoadAndNeverRunsAnyCodeFromTheJar(@TempDir Path tmp) throws Exception {
        File jar = buildJar(tmp, "rejected.jar", RejectedTestExtension.class.getName(), true);

        // No trust policy installed => DENY_ALL.
        assertNull(loader.loadExtension(jar), "an unapproved JAR must not load");
        assertEquals(0, loader.getExtensionCount());

        // The security property under test: inspecting the JAR must not initialise or
        // instantiate anything inside it.
        assertNull(System.getProperty(RejectedTestExtension.CLASS_INITIALIZED_PROPERTY),
                "static initialiser ran for an unapproved extension");

        assertEquals(1, errors.size());
        assertTrue(errors.get(0).contains("not approved"), errors.get(0));
    }

    @Test
    void approvedFingerprintLoadsAndInstantiatesTheExtension(@TempDir Path tmp) throws Exception {
        File jar = buildJar(tmp, "approved.jar", ApprovedTestExtension.class.getName(), true);
        loader.setTrustPolicy(ExtensionLoader.allowFingerprints(Set.of(ExtensionLoader.sha256(jar))));

        ExtensionLoader.LoadedExtension ext = loader.loadExtension(jar);

        assertNotNull(ext, "an approved JAR must load; errors=" + errors);
        assertEquals("Approved Test Extension", ext.getName());
        assertEquals("1.2.3", ext.getVersion());
        assertEquals("IronSuite Tests", ext.getAuthor());
        assertEquals(hexSha256(jar), ext.getSha256());
        assertTrue(ext.isActive());
        assertEquals(1, loader.getExtensionCount());
        assertEquals(1, loader.getActiveExtensions().size());
        assertTrue(errors.isEmpty(), errors.toString());
    }

    @Test
    void initializeIsCalledWithTheConfiguredContext(@TempDir Path tmp) throws Exception {
        File jar = buildJar(tmp, "approved.jar", ApprovedTestExtension.class.getName(), true);
        loader.setTrustPolicy(ExtensionLoader.allowFingerprints(Set.of(ExtensionLoader.sha256(jar))));

        // A do-nothing context; the fixture never calls back into it.
        ExtensionAPI.ExtensionContext ctx = (ExtensionAPI.ExtensionContext) java.lang.reflect.Proxy
                .newProxyInstance(getClass().getClassLoader(),
                        new Class<?>[]{ExtensionAPI.ExtensionContext.class},
                        (proxy, method, args) -> null);
        loader.setContext(ctx);

        ExtensionLoader.LoadedExtension ext = loader.loadExtension(jar);
        assertNotNull(ext, "errors=" + errors);
        assertEquals("true", System.getProperty(ApprovedTestExtension.INITIALIZE_CALLED_PROPERTY));
        assertTrue(ext.isActive());
        assertNull(ext.getErrorMessage());
    }

    @Test
    void approvalIsBoundToBytesNotFilename(@TempDir Path tmp) throws Exception {
        File jar = buildJar(tmp, "approved.jar", ApprovedTestExtension.class.getName(), true);
        // Approve a different fingerprint: same filename, wrong bytes.
        loader.setTrustPolicy(ExtensionLoader.allowFingerprints(
                Set.of("0000000000000000000000000000000000000000000000000000000000000000")));

        assertNull(loader.loadExtension(jar));
        assertEquals(0, loader.getExtensionCount());
    }

    @Test
    void nullPolicyRestoresDenyAll(@TempDir Path tmp) throws Exception {
        File jar = buildJar(tmp, "approved.jar", ApprovedTestExtension.class.getName(), true);
        loader.setTrustPolicy(ExtensionLoader.allowFingerprints(Set.of(ExtensionLoader.sha256(jar))));
        loader.setTrustPolicy(null);

        assertSame(ExtensionLoader.DENY_ALL, loader.getTrustPolicy());
        assertNull(loader.loadExtension(jar));
    }

    // ── Entry-class resolution ──

    @Test
    void resolvesEntryClassByScanningWhenManifestAttributeIsAbsent(@TempDir Path tmp) throws Exception {
        File jar = buildJar(tmp, "unlabelled.jar", ApprovedTestExtension.class.getName(), false);
        loader.setTrustPolicy(ExtensionLoader.allowFingerprints(Set.of(ExtensionLoader.sha256(jar))));

        ExtensionLoader.LoadedExtension ext = loader.loadExtension(jar);
        assertNotNull(ext, "scanning fallback must still find the entry class; errors=" + errors);
        assertEquals("Approved Test Extension", ext.getName());
    }

    @Test
    void jarWithoutAnyExtensionClassIsRejected(@TempDir Path tmp) throws Exception {
        File jar = buildJar(tmp, "empty.jar", null, false);
        // Approve it, to prove the rejection is about content and not about trust.
        loader.setTrustPolicy(ExtensionLoader.allowFingerprints(Set.of(ExtensionLoader.sha256(jar))));

        assertNull(loader.loadExtension(jar));
        assertEquals(1, errors.size());
        assertTrue(errors.get(0).contains("No classes implementing ExtensionAPI"), errors.get(0));
    }

    // ── Fingerprinting ──

    @Test
    void sha256MatchesAPlainDigestAndIsStable(@TempDir Path tmp) throws Exception {
        File jar = buildJar(tmp, "approved.jar", ApprovedTestExtension.class.getName(), true);

        String once = ExtensionLoader.sha256(jar);
        assertEquals(hexSha256(jar), once);
        assertEquals(once, ExtensionLoader.sha256(jar));
        assertEquals(64, once.length());
        assertEquals(once.toLowerCase(), once);
    }

    // ── Lifecycle and bad input ──

    @Test
    void duplicateLoadOfTheSameFileIsRejected(@TempDir Path tmp) throws Exception {
        File jar = buildJar(tmp, "approved.jar", ApprovedTestExtension.class.getName(), true);
        loader.setTrustPolicy(ExtensionLoader.allowFingerprints(Set.of(ExtensionLoader.sha256(jar))));

        assertNotNull(loader.loadExtension(jar));
        assertNull(loader.loadExtension(jar));
        assertEquals(1, loader.getExtensionCount());
        assertTrue(errors.stream().anyMatch(e -> e.contains("already loaded")), errors.toString());
    }

    @Test
    void unloadCallsShutdownAndRemovesTheExtension(@TempDir Path tmp) throws Exception {
        File jar = buildJar(tmp, "approved.jar", ApprovedTestExtension.class.getName(), true);
        loader.setTrustPolicy(ExtensionLoader.allowFingerprints(Set.of(ExtensionLoader.sha256(jar))));
        ExtensionLoader.LoadedExtension ext = loader.loadExtension(jar);
        assertNotNull(ext);

        assertTrue(loader.unloadExtension(ext));
        assertEquals("true", System.getProperty(ApprovedTestExtension.SHUTDOWN_CALLED_PROPERTY));
        assertEquals(0, loader.getExtensionCount());
        assertFalse(ext.isActive());
        // Unloading twice is a no-op rather than an error.
        assertFalse(loader.unloadExtension(ext));
    }

    @Test
    void loadFromDirectorySkipsNonJarFiles(@TempDir Path tmp) throws Exception {
        File jar = buildJar(tmp, "approved.jar", ApprovedTestExtension.class.getName(), true);
        Files.writeString(tmp.resolve("notes.txt"), "not an extension");
        loader.setTrustPolicy(ExtensionLoader.allowFingerprints(Set.of(ExtensionLoader.sha256(jar))));

        List<ExtensionLoader.LoadedExtension> loaded = loader.loadFromDirectory(tmp.toFile());
        assertEquals(1, loaded.size());
    }

    @Test
    void malformedInputIsRejectedWithoutThrowing(@TempDir Path tmp) throws Exception {
        Path text = tmp.resolve("notes.txt");
        Files.writeString(text, "hello");

        assertNull(loader.loadExtension(text.toFile()), "a non-JAR must be rejected");
        assertNull(loader.loadExtension(tmp.resolve("missing.jar").toFile()));
        // A null argument must be rejected, not thrown from.
        assertNull(loader.loadExtension(null));
        assertEquals(0, loader.getExtensionCount());
    }

    @Test
    void corruptJarIsReportedRatherThanPropagated(@TempDir Path tmp) throws Exception {
        Path fake = tmp.resolve("corrupt.jar");
        Files.write(fake, "this is not a zip archive".getBytes(StandardCharsets.UTF_8));
        loader.setTrustPolicy((f, sha, cls) -> true);

        assertNull(loader.loadExtension(fake.toFile()));
        assertEquals(1, errors.size());
        assertEquals(0, loader.getExtensionCount());
    }
}
