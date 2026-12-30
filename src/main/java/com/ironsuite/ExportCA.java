package com.ironsuite;

import com.ironsuite.core.SSLContextManager;
import java.io.File;

/**
 * Utility to generate and export the IronSuite CA certificate
 * without starting the full application.
 */
public class ExportCA {
    public static void main(String[] args) {
        try {
            System.out.println("===========================================");
            System.out.println("  IronSuite CA Certificate Generator");
            System.out.println("===========================================");
            System.out.println();

            SSLContextManager sslMgr = SSLContextManager.getInstance();

            // Try to load existing CA
            if (sslMgr.loadPersistedCA()) {
                System.out.println("[OK] Loaded existing CA certificate.");
            } else {
                System.out.println("[*] Generating new CA certificate...");
                sslMgr.generateCACertificate();
                System.out.println("[OK] CA certificate generated.");
            }

            // Export paths
            String home = System.getProperty("user.home");
            File pemFile = new File(home, ".ironsuite/ironsuite-ca.pem");
            File derFile = new File(home, ".ironsuite/ironsuite-ca.crt");

            // Export PEM (for Linux/Firefox)
            sslMgr.exportCACertificate(pemFile);
            System.out.println("[OK] PEM exported: " + pemFile.getAbsolutePath());

            // Export DER/CRT (for Windows)
            try {
                java.security.cert.X509Certificate cert = sslMgr.getCACertificate();
                try (java.io.FileOutputStream fos = new java.io.FileOutputStream(derFile)) {
                    fos.write(cert.getEncoded());
                }
                System.out.println("[OK] CRT exported: " + derFile.getAbsolutePath());
            } catch (Exception e) {
                System.err.println("[!] CRT export failed: " + e.getMessage());
            }

            System.out.println();
            System.out.println("Certificate files are in: " + home + "\\.ironsuite\\");
            System.out.println();
            System.out.println("To install:");
            System.out.println("  Windows: Double-click ironsuite-ca.crt -> Install Certificate");
            System.out.println("  Firefox: Settings -> Certificates -> Import ironsuite-ca.pem");
            System.out.println("  Linux:   sudo cp ironsuite-ca.pem /usr/local/share/ca-certificates/ironsuite.crt");
            System.out.println("           sudo update-ca-certificates");

        } catch (Exception e) {
            System.err.println("[ERROR] " + e.getMessage());
            e.printStackTrace();
        }
    }
}
