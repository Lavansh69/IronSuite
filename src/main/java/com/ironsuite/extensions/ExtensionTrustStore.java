package com.ironsuite.extensions;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.*;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Persisted record of the extension JARs the operator has approved.
 * <p>
 * Approvals are keyed by the lowercase-hex SHA-256 of the JAR bytes, never by filename, so
 * renaming or re-packaging a JAR invalidates its approval. The store is a single JSON file in
 * the IronSuite configuration directory, written atomically (temp file + move) so that a crash
 * mid-write cannot leave a truncated allow-list behind.
 * <p>
 * A missing or unreadable file is treated as an empty store rather than a startup failure: the
 * safe fallback is to ask the operator again, not to refuse the whole application.
 */
public class ExtensionTrustStore {

    private static final Logger LOG = Logger.getLogger(ExtensionTrustStore.class.getName());
    private static final int FORMAT_VERSION = 1;
    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();

    private final Path file;
    private final Map<String, Approval> approvals = new HashMap<>();

    /**
     * @param file the JSON file approvals are kept in; need not exist yet
     */
    public ExtensionTrustStore(Path file) {
        this.file = Objects.requireNonNull(file, "file");
        load();
    }

    /** An approval entry: when it was granted and the human-readable reason the operator gave. */
    public static final class Approval {
        private final String sha256;
        private final String note;
        private final long approvedAt;

        public Approval(String sha256, String note, long approvedAt) {
            this.sha256 = sha256;
            this.note = note;
            this.approvedAt = approvedAt;
        }

        public String getSha256() { return sha256; }
        public String getNote() { return note; }
        public long getApprovedAt() { return approvedAt; }
    }

    private static final class StoreFormat {
        int version = FORMAT_VERSION;
        List<Approval> approvals = new ArrayList<>();
    }

    /**
     * Reads the store. Corrupt or unreadable content logs a warning and yields an empty store
     * (every JAR will be re-approved interactively) rather than propagating an exception.
     */
    public synchronized void load() {
        approvals.clear();
        if (!Files.isRegularFile(file)) return;
        try {
            String json = Files.readString(file);
            StoreFormat parsed = GSON.fromJson(json, StoreFormat.class);
            if (parsed != null && parsed.approvals != null) {
                for (Approval a : parsed.approvals) {
                    if (a != null && a.sha256 != null) {
                        approvals.put(normalize(a.sha256), a);
                    }
                }
            }
            if (parsed != null && parsed.version != FORMAT_VERSION) {
                LOG.info("Extension trust store format version " + parsed.version
                        + " (expected " + FORMAT_VERSION + ") — loaded with defaults.");
            }
        } catch (Exception e) {
            LOG.log(Level.WARNING, "Could not read extension approvals from " + file
                    + " — starting with an empty allow-list", e);
        }
    }

    /**
     * Writes the store atomically. Failure to persist is logged but does not discard the
     * in-memory approval: the operator already decided, and a read-only home directory should
     * not unload an extension mid-session.
     */
    public synchronized void save() {
        try {
            Files.createDirectories(file.getParent());
            StoreFormat out = new StoreFormat();
            out.approvals = new ArrayList<>(approvals.values());
            Path tmp = file.resolveSibling(file.getFileName() + ".tmp");
            Files.writeString(tmp, GSON.toJson(out));
            Files.move(tmp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException e) {
            LOG.log(Level.WARNING, "Could not persist extension approvals to " + file, e);
        }
    }

    /** True if this fingerprint was previously approved. */
    public synchronized boolean isApproved(String sha256) {
        return sha256 != null && approvals.containsKey(normalize(sha256));
    }

    /**
     * Records an approval and persists it immediately, so approval survives a restart.
     *
     * @param sha256 lowercase hex SHA-256 of the approved JAR
     * @param note   why the operator approved it (shown later in the UI); may be empty
     */
    public synchronized void approve(String sha256, String note) {
        if (sha256 == null) return;
        approvals.put(normalize(sha256), new Approval(normalize(sha256),
                note != null ? note : "", System.currentTimeMillis()));
        save();
    }

    /** Removes an approval and persists the change. */
    public synchronized void revoke(String sha256) {
        if (sha256 == null) return;
        approvals.remove(normalize(sha256));
        save();
    }

    /** A snapshot of every approval, in no defined order. */
    public synchronized List<Approval> getApprovals() {
        return List.copyOf(approvals.values());
    }

    /** The set of approved fingerprints, for fingerprint allow-list policies. */
    public synchronized Set<String> getApprovedFingerprints() {
        return Set.copyOf(approvals.keySet());
    }

    public Path getFile() {
        return file;
    }

    /** Fingerprints are compared case-insensitively; accept either case on input. */
    private static String normalize(String sha256) {
        return sha256.trim().toLowerCase(Locale.ROOT);
    }
}
