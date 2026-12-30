package com.ironsuite.core;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import javax.net.ssl.*;
import java.io.*;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.security.cert.X509Certificate;
import java.util.Calendar;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Manages SSL/TLS certificates for IronSuite's MITM proxy.
 * Generates a CA root certificate and dynamically creates per-host server certificates
 * signed by the CA for transparent HTTPS interception.
 * <p>
 * Uses BouncyCastle 1.77 for all certificate operations.
 */
public final class SSLContextManager {

    private static final Logger LOG = Logger.getLogger(SSLContextManager.class.getName());
    private static final String CA_ALIAS = "ironsuite-ca";
    private static final String CA_KEYSTORE_FILE = "ca.p12";
    private static final String CA_PASSWORD_FILE = "ca.pwd";

    /**
     * Password used only for in-memory keystores that are never written to disk.
     * Randomised per JVM so no fixed secret exists anywhere in the codebase.
     */
    private static final char[] EPHEMERAL_KEYSTORE_PASSWORD = generateRandomPassword();

    /**
     * Legacy fixed password used by IronSuite &lt;= 2.1.0 for the on-disk CA keystore.
     * Retained ONLY to migrate an existing keystore to a per-install random password.
     */
    private static final char[] LEGACY_KEYSTORE_PASSWORD = "ironsuite".toCharArray();

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private static volatile SSLContextManager instance;

    private KeyPair caKeyPair;
    private X509Certificate caCertificate;
    /** Bounded LRU cache for per-host server SSL contexts. */
    private static final int MAX_CACHED_CONTEXTS = 500;
    private final Map<String, SSLContext> serverContextCache =
            Collections.synchronizedMap(new LinkedHashMap<String, SSLContext>(64, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, SSLContext> eldest) {
                    return size() > MAX_CACHED_CONTEXTS;
                }
            });
    private volatile SSLContext upstreamClientContext;
    private volatile SSLContext insecureUpstreamClientContext;

    /**
     * Whether outgoing (proxy/repeater -&gt; target) TLS connections may skip certificate
     * validation. Secure by default; must be enabled explicitly and is logged loudly.
     */
    private volatile boolean allowInsecureUpstreamTls = false;

    /** Cached per-install password for the on-disk CA keystore. */
    private volatile char[] caKeystorePassword;

    private SSLContextManager() {}

    /**
     * Get the singleton instance.
     */
    public static SSLContextManager getInstance() {
        if (instance == null) {
            synchronized (SSLContextManager.class) {
                if (instance == null) {
                    instance = new SSLContextManager();
                }
            }
        }
        return instance;
    }

    /**
     * Check if the CA certificate has been generated.
     */
    public boolean isCAGenerated() {
        return caCertificate != null && caKeyPair != null;
    }

    /**
     * Generate a self-signed CA root certificate with RSA 2048-bit key pair.
     * The CA certificate is valid for 10 years.
     */
    public void generateCACertificate() {
        try {
            LOG.info("Generating IronSuite CA certificate...");

            // Generate RSA 2048-bit key pair
            KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", "BC");
            keyGen.initialize(2048, new SecureRandom());
            this.caKeyPair = keyGen.generateKeyPair();

            // Certificate validity: 10 years, starting 30 days in the past to avoid clock skew
            Date notBefore = new Date(System.currentTimeMillis() - 24 * 60 * 60 * 1000L * 30);
            Calendar cal = Calendar.getInstance();
            cal.setTime(new Date());
            cal.add(Calendar.YEAR, 10);
            Date notAfter = cal.getTime();

            // Subject and Issuer (self-signed)
            X500Name issuer = new X500Name("CN=IronSuite CA, O=IronSuite, OU=Security Testing");
            BigInteger serial = new BigInteger(128, new SecureRandom());

            // Build certificate
            X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                    issuer, serial, notBefore, notAfter, issuer, caKeyPair.getPublic());

            // Extensions
            JcaX509ExtensionUtils extUtils = new JcaX509ExtensionUtils();

            // Basic Constraints: this IS a CA
            builder.addExtension(Extension.basicConstraints, true,
                    new BasicConstraints(true));

            // Key Usage: certificate signing, CRL signing
            builder.addExtension(Extension.keyUsage, true,
                    new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));

            // Subject Key Identifier
            builder.addExtension(Extension.subjectKeyIdentifier, false,
                    extUtils.createSubjectKeyIdentifier(caKeyPair.getPublic()));

            // Authority Key Identifier (for root self-signed CA, AKI = SKI)
            builder.addExtension(Extension.authorityKeyIdentifier, false,
                    extUtils.createAuthorityKeyIdentifier(caKeyPair.getPublic()));

            // Sign with SHA256WithRSA
            ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA")
                    .setProvider("BC").build(caKeyPair.getPrivate());

            this.caCertificate = new JcaX509CertificateConverter()
                    .setProvider("BC").getCertificate(builder.build(signer));

            // Persist to user home directory
            persistCA();

            LOG.info("CA certificate generated successfully: " + caCertificate.getSubjectX500Principal());
        } catch (Exception e) {
            LOG.log(Level.SEVERE, "Failed to generate CA certificate", e);
            throw new RuntimeException("CA certificate generation failed", e);
        }
    }

    /**
     * Get the CA certificate.
     */
    public X509Certificate getCACertificate() {
        ensureCAGenerated();
        return caCertificate;
    }

    /**
     * Get the CA private key.
     */
    public PrivateKey getCAPrivateKey() {
        ensureCAGenerated();
        return caKeyPair.getPrivate();
    }

    /**
     * Create an SSLContext for a server certificate matching the given hostname.
     * The server certificate is signed by the CA and cached by hostname.
     *
     * @param hostname the target hostname for the certificate
     * @return an SSLContext configured with the generated server certificate
     */
    public SSLContext createServerSSLContext(String hostname) {
        ensureCAGenerated();
        SSLContext cached = serverContextCache.get(hostname);
        if (cached != null) return cached;
        SSLContext ctx = generateServerContext(hostname);
        serverContextCache.put(hostname, ctx);
        return ctx;
    }

    /**
     * Whether insecure (unvalidated) upstream TLS is currently permitted.
     */
    public boolean isAllowInsecureUpstreamTls() {
        return allowInsecureUpstreamTls;
    }

    /**
     * Explicitly permit or forbid unvalidated upstream TLS for outgoing connections.
     * <p>
     * Disabled by default. Enabling it is a deliberate, logged decision — it is
     * sometimes required to test targets using self-signed or expired certificates,
     * but it removes protection against interception of IronSuite's own traffic.
     * Verification is never disabled globally or silently.
     *
     * @param allow true to skip upstream certificate validation
     */
    public void setAllowInsecureUpstreamTls(boolean allow) {
        if (allow == this.allowInsecureUpstreamTls) return;
        this.allowInsecureUpstreamTls = allow;
        if (allow) {
            LOG.warning("Upstream TLS certificate validation DISABLED by explicit configuration. "
                    + "Connections from IronSuite to target servers are no longer authenticated.");
        } else {
            LOG.info("Upstream TLS certificate validation re-enabled.");
        }
    }

    /**
     * Create the SSLContext used for outgoing connections from IronSuite to target
     * servers (proxy upstream, Repeater, etc.).
     * <p>
     * By default this validates the target's certificate chain against the JVM trust
     * store and callers should also enable hostname verification. Validation is only
     * skipped when {@link #setAllowInsecureUpstreamTls(boolean)} has been explicitly
     * enabled.
     *
     * @return a validating SSLContext, or an unvalidated one if explicitly allowed
     */
    public SSLContext createUpstreamClientSSLContext() {
        return allowInsecureUpstreamTls ? insecureUpstreamContext() : validatingUpstreamContext();
    }

    private SSLContext validatingUpstreamContext() {
        SSLContext cached = upstreamClientContext;
        if (cached != null) return cached;
        synchronized (this) {
            if (upstreamClientContext == null) {
                try {
                    // null TrustManagers => JVM default trust store (validates the chain).
                    SSLContext ctx = SSLContext.getInstance("TLS");
                    ctx.init(null, null, new SecureRandom());
                    upstreamClientContext = ctx;
                } catch (Exception e) {
                    LOG.log(Level.SEVERE, "Failed to create validating upstream SSLContext", e);
                    throw new RuntimeException("Upstream SSLContext creation failed", e);
                }
            }
            return upstreamClientContext;
        }
    }

    private SSLContext insecureUpstreamContext() {
        SSLContext cached = insecureUpstreamClientContext;
        if (cached != null) return cached;
        synchronized (this) {
            if (insecureUpstreamClientContext == null) {
                try {
                    TrustManager[] trustAll = new TrustManager[]{
                            new X509TrustManager() {
                                @Override
                                public void checkClientTrusted(X509Certificate[] chain, String authType) {}

                                @Override
                                public void checkServerTrusted(X509Certificate[] chain, String authType) {}

                                @Override
                                public X509Certificate[] getAcceptedIssuers() {
                                    return new X509Certificate[0];
                                }
                            }
                    };
                    SSLContext ctx = SSLContext.getInstance("TLS");
                    ctx.init(null, trustAll, new SecureRandom());
                    insecureUpstreamClientContext = ctx;
                } catch (Exception e) {
                    LOG.log(Level.SEVERE, "Failed to create insecure upstream SSLContext", e);
                    throw new RuntimeException("Insecure SSLContext creation failed", e);
                }
            }
            return insecureUpstreamClientContext;
        }
    }

    /**
     * Export the CA certificate to a file in PEM format.
     * Users can install this in their browser/OS to trust the proxy.
     *
     * @param outputFile the destination file
     */
    public void exportCACertificate(File outputFile) {
        ensureCAGenerated();
        try (JcaPEMWriter pemWriter = new JcaPEMWriter(new FileWriter(outputFile))) {
            pemWriter.writeObject(caCertificate);
            pemWriter.flush();
            LOG.info("CA certificate exported to: " + outputFile.getAbsolutePath());
        } catch (IOException e) {
            LOG.log(Level.SEVERE, "Failed to export CA certificate", e);
            throw new RuntimeException("CA certificate export failed", e);
        }
    }

    /**
     * Import an existing CA certificate and private key from PEM files.
     *
     * @param certFile the PEM-encoded certificate file
     * @param keyFile the PEM-encoded private key file
     */
    public void importCACertificate(File certFile, File keyFile) {
        try {
            // Read certificate
            java.security.cert.CertificateFactory cf = java.security.cert.CertificateFactory.getInstance("X.509");
            try (InputStream is = new FileInputStream(certFile)) {
                this.caCertificate = (X509Certificate) cf.generateCertificate(is);
            }

            // Read private key (PKCS8 PEM format)
            String keyPem = Files.readString(keyFile.toPath());
            keyPem = keyPem.replace("-----BEGIN PRIVATE KEY-----", "")
                    .replace("-----END PRIVATE KEY-----", "")
                    .replace("-----BEGIN RSA PRIVATE KEY-----", "")
                    .replace("-----END RSA PRIVATE KEY-----", "")
                    .replaceAll("\\s+", "");
            byte[] keyBytes = java.util.Base64.getDecoder().decode(keyPem);
            java.security.spec.PKCS8EncodedKeySpec keySpec = new java.security.spec.PKCS8EncodedKeySpec(keyBytes);
            KeyFactory kf = KeyFactory.getInstance("RSA");
            PrivateKey privateKey = kf.generatePrivate(keySpec);

            this.caKeyPair = new KeyPair(caCertificate.getPublicKey(), privateKey);

            // Clear cached server contexts since CA changed
            serverContextCache.clear();

            LOG.info("CA certificate imported from: " + certFile.getAbsolutePath());
        } catch (Exception e) {
            LOG.log(Level.SEVERE, "Failed to import CA certificate", e);
            throw new RuntimeException("CA certificate import failed", e);
        }
    }

    // ========== Private Methods ==========

    private SSLContext generateServerContext(String hostname) {
        try {
            // Generate RSA 2048-bit key pair for the server cert
            KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", "BC");
            keyGen.initialize(2048, new SecureRandom());
            KeyPair serverKeyPair = keyGen.generateKeyPair();

            // Certificate validity starts 30 days in the past (to avoid clock skew issues)
            Date notBefore = new Date(System.currentTimeMillis() - 24 * 60 * 60 * 1000L * 1);
            Calendar cal = Calendar.getInstance();
            cal.setTime(notBefore);
            cal.add(Calendar.DAY_OF_YEAR, 397);
            Date notAfter = cal.getTime();

            // Precise binary match for issuer DN to guarantee path validation
            X500Name issuer = X500Name.getInstance(caCertificate.getSubjectX500Principal().getEncoded());
            X500Name subject = new X500Name("CN=" + hostname);
            
            // Positive random serial number to avoid conflicts and serialization issues
            BigInteger serial = new BigInteger(128, new SecureRandom());

            X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                    issuer, serial, notBefore, notAfter, subject, serverKeyPair.getPublic());

            // 1. Basic Constraints (must be cA=false for leaf certificates)
            builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));

            // 2. Key Usage (standard digital signature and key encipherment for TLS server certs)
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment));

            // 3. Subject Alternative Name (SAN) - required by Chrome/modern browsers
            GeneralName sanName;
            if (isIpAddress(hostname)) {
                sanName = new GeneralName(GeneralName.iPAddress, hostname);
            } else {
                sanName = new GeneralName(GeneralName.dNSName, hostname);
            }
            builder.addExtension(Extension.subjectAlternativeName, false, new DERSequence(new ASN1Encodable[]{sanName}));

            // 4. Extended Key Usage (serverAuth)
            builder.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth));

            JcaX509ExtensionUtils extUtils = new JcaX509ExtensionUtils();

            // 5. Subject Key Identifier (SKI)
            builder.addExtension(Extension.subjectKeyIdentifier, false, extUtils.createSubjectKeyIdentifier(serverKeyPair.getPublic()));

            // 6. Authority Key Identifier (AKI)
            builder.addExtension(Extension.authorityKeyIdentifier, false, extUtils.createAuthorityKeyIdentifier(caCertificate));

            // Sign with CA private key using SHA256WithRSA
            ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA")
                    .setProvider("BC").build(caKeyPair.getPrivate());

            X509Certificate serverCert = new JcaX509CertificateConverter()
                    .setProvider("BC").getCertificate(builder.build(signer));

            // Build KeyStore with certificate chain (in-memory only; ephemeral password)
            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(null, EPHEMERAL_KEYSTORE_PASSWORD);
            ks.setKeyEntry("server", serverKeyPair.getPrivate(), EPHEMERAL_KEYSTORE_PASSWORD,
                    new X509Certificate[]{serverCert, caCertificate});

            // Create SSLContext
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, EPHEMERAL_KEYSTORE_PASSWORD);

            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(kmf.getKeyManagers(), null, new SecureRandom());

            LOG.fine("Generated server SSL context for: " + hostname);
            return ctx;
        } catch (Exception e) {
            LOG.log(Level.SEVERE, "Failed to generate server SSL context for: " + hostname, e);
            throw new RuntimeException("Server SSL context generation failed for: " + hostname, e);
        }
    }

    private void persistCA() {
        try {
            Path ironsuiteDir = ironsuiteDir();
            Files.createDirectories(ironsuiteDir);
            Path keystorePath = ironsuiteDir.resolve(CA_KEYSTORE_FILE);
            char[] password = caKeystorePassword();

            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(null, password);
            ks.setKeyEntry(CA_ALIAS, caKeyPair.getPrivate(), password,
                    new X509Certificate[]{caCertificate});

            try (OutputStream os = Files.newOutputStream(keystorePath)) {
                ks.store(os, password);
            }
            // The CA private key is the platform's most sensitive secret: restrict the file.
            restrictToOwner(keystorePath);
            LOG.info("CA keystore persisted to: " + keystorePath);

            // Also export PEM for easy installation
            Path pemPath = ironsuiteDir.resolve("ironsuite-ca.pem");
            exportCACertificate(pemPath.toFile());
        } catch (Exception e) {
            LOG.log(Level.WARNING, "Failed to persist CA certificate (non-fatal)", e);
        }
    }

    private static Path ironsuiteDir() {
        return Path.of(System.getProperty("user.home"), ".ironsuite");
    }

    /**
     * Generate a strong random password for keystore encryption.
     */
    private static char[] generateRandomPassword() {
        byte[] raw = new byte[32];
        new SecureRandom().nextBytes(raw);
        return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(raw).toCharArray();
    }

    /**
     * Load (or create on first use) the per-install password protecting the on-disk CA
     * keystore. Replaces the previously hardcoded password so no secret is embedded in
     * the shipped code. The password file is restricted to the owner.
     */
    private char[] caKeystorePassword() throws IOException {
        char[] cached = caKeystorePassword;
        if (cached != null) return cached;
        synchronized (this) {
            if (caKeystorePassword == null) {
                Path dir = ironsuiteDir();
                Path pwdPath = dir.resolve(CA_PASSWORD_FILE);
                if (Files.exists(pwdPath)) {
                    String existing = Files.readString(pwdPath, java.nio.charset.StandardCharsets.UTF_8).trim();
                    if (!existing.isEmpty()) {
                        caKeystorePassword = existing.toCharArray();
                        return caKeystorePassword;
                    }
                }
                char[] generated = generateRandomPassword();
                Files.createDirectories(dir);
                Files.writeString(pwdPath, new String(generated), java.nio.charset.StandardCharsets.UTF_8);
                restrictToOwner(pwdPath);
                caKeystorePassword = generated;
            }
            return caKeystorePassword;
        }
    }

    /**
     * Restrict a file so only the owning user can read or write it.
     * Uses POSIX permissions where available, falling back to the portable
     * {@link File} permission flags on non-POSIX filesystems.
     * <p>
     * On Windows the fallback is best-effort: the file lives under the user profile
     * directory, whose ACL already restricts access to the owning user.
     */
    private static void restrictToOwner(Path path) {
        try {
            Files.setPosixFilePermissions(path,
                    java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
            return;
        } catch (UnsupportedOperationException | IOException e) {
            LOG.log(Level.FINE, "POSIX permissions unavailable; using portable fallback", e);
        }
        File f = path.toFile();
        // Strip all access, then re-grant to the owner only.
        boolean ok = f.setReadable(false, false) & f.setWritable(false, false)
                & f.setReadable(true, true) & f.setWritable(true, true);
        LOG.log(Level.FINE, "Portable permission restriction on {0} fully applied: {1}",
                new Object[]{path, ok});
    }

    /**
     * Attempt to load a previously persisted CA certificate from disk.
     *
     * @return true if a CA was loaded from disk
     */
    public boolean loadPersistedCA() {
        try {
            Path keystorePath = ironsuiteDir().resolve(CA_KEYSTORE_FILE);
            if (!Files.exists(keystorePath)) return false;

            KeyStore ks = KeyStore.getInstance("PKCS12");
            char[] password = caKeystorePassword();
            boolean migratedFromLegacy = false;

            try (InputStream is = Files.newInputStream(keystorePath)) {
                ks.load(is, password);
            } catch (IOException primaryFailure) {
                // A keystore written by an older build used a fixed password. Try it once
                // so existing installs keep working, then re-encrypt with the new one.
                try (InputStream is = Files.newInputStream(keystorePath)) {
                    ks.load(is, LEGACY_KEYSTORE_PASSWORD);
                    migratedFromLegacy = true;
                    LOG.info("CA keystore used the legacy fixed password; migrating to a "
                            + "per-install random password.");
                } catch (Exception legacyFailure) {
                    throw primaryFailure;
                }
            }

            if (!ks.containsAlias(CA_ALIAS)) return false;

            char[] entryPassword = migratedFromLegacy ? LEGACY_KEYSTORE_PASSWORD : password;
            PrivateKey privateKey = (PrivateKey) ks.getKey(CA_ALIAS, entryPassword);
            X509Certificate cert = (X509Certificate) ks.getCertificate(CA_ALIAS);

            if (privateKey != null && cert != null) {
                this.caCertificate = cert;
                this.caKeyPair = new KeyPair(cert.getPublicKey(), privateKey);
                LOG.info("Loaded persisted CA certificate: " + cert.getSubjectX500Principal());
                if (migratedFromLegacy) {
                    // Rewrite the keystore under the new random password.
                    persistCA();
                }
                return true;
            }
        } catch (Exception e) {
            LOG.log(Level.WARNING, "Failed to load persisted CA (will generate new one)", e);
        }
        return false;
    }

    private synchronized void ensureCAGenerated() {
        if (!isCAGenerated()) {
            if (!loadPersistedCA()) {
                generateCACertificate();
            }
        }
    }

    private boolean isIpAddress(String hostname) {
        if (hostname == null) return false;
        // Check IPv4
        if (hostname.matches("^\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}$")) {
            return true;
        }
        // Check IPv6 properly
        try {
            java.net.InetAddress addr = java.net.InetAddress.getByName(hostname);
            return addr instanceof java.net.Inet6Address;
        } catch (Exception e) {
            return false;
        }
    }
}
