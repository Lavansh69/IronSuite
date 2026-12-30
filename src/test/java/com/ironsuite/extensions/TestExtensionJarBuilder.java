package com.ironsuite.extensions;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;

import static org.junit.jupiter.api.Assertions.assertNotNull;

/**
 * Assembles extension JARs at runtime from the compiled fixture classes on the test classpath,
 * so the extension tests never need binary fixtures checked in.
 */
final class TestExtensionJarBuilder {

    private TestExtensionJarBuilder() {}

    /**
     * Builds a JAR containing the compiled bytes of {@code entryClass}.
     *
     * @param declareInManifest whether to record the class in the
     *                          {@code IronSuite-Extension-Class} manifest attribute
     */
    static File buildJar(File dir, String jarName, String entryClass, boolean declareInManifest)
            throws IOException {
        File jar = new File(dir, jarName);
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

    private static byte[] classBytes(String resourcePath) throws IOException {
        try (InputStream in = TestExtensionJarBuilder.class.getClassLoader()
                .getResourceAsStream(resourcePath)) {
            assertNotNull(in, "fixture class not on test classpath: " + resourcePath);
            return in.readAllBytes();
        }
    }
}
