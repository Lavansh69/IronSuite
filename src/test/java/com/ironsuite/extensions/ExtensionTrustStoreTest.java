package com.ironsuite.extensions;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for the persisted allow-list of approved extension fingerprints.
 * <p>
 * The store is the durable half of the operator-approval workflow: it is what turns
 * "approve once" into "approve forever", and it is read at load time before any
 * third-party code runs. So the guarantees under test are that it persists, that it
 * never throws on bad input, and that lookups are keyed on normalised fingerprints.
 */
class ExtensionTrustStoreTest {

    private static final String SHA_A =
            "aaaaaaaabbbbccccddddeeeeeeeeeeffffffff00112233445566778899aabbccddeeff";
    private static final String SHA_B =
            "1111111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0000";

    @TempDir
    Path tmp;

    private Path storeFile() {
        return tmp.resolve("extension_approvals.json");
    }

    private ExtensionTrustStore.Approval find(List<ExtensionTrustStore.Approval> all, String sha) {
        return all.stream().filter(a -> sha.equals(a.getSha256())).findFirst().orElse(null);
    }

    // ── Normalisation ──

    @Test
    void approveNormalisesAndIsCaseInsensitiveAtLookup() {
        ExtensionTrustStore store = new ExtensionTrustStore(storeFile());

        store.approve(SHA_A.toUpperCase(), "typed by hand");

        assertTrue(store.isApproved(SHA_A));
        assertTrue(store.isApproved(SHA_A.toUpperCase()));
        assertEquals(Set.of(SHA_A), store.getApprovedFingerprints());
    }

    @Test
    void isApprovedRejectsNullAndUnapprovedWithoutThrowing() {
        ExtensionTrustStore store = new ExtensionTrustStore(storeFile());

        assertFalse(store.isApproved(null));
        assertFalse(store.isApproved(""));
        assertFalse(store.isApproved("  "));
        assertFalse(store.isApproved(SHA_A));
    }

    @Test
    void revokeRemovesTheApproval() {
        ExtensionTrustStore store = new ExtensionTrustStore(storeFile());
        store.approve(SHA_A, null);
        store.approve(SHA_B, null);

        store.revoke(SHA_A);
        assertFalse(store.isApproved(SHA_A));
        assertTrue(store.isApproved(SHA_B));
        assertEquals(Set.of(SHA_B), store.getApprovedFingerprints());

        // Revoking an unknown fingerprint is a no-op, not an error.
        store.revoke(SHA_A);
        assertEquals(Set.of(SHA_B), store.getApprovedFingerprints());
    }

    // ── Persistence ──

    @Test
    void approvalsSurviveReloadFromDisk() throws IOException {
        Path file = storeFile();
        ExtensionTrustStore first = new ExtensionTrustStore(file);
        first.approve(SHA_A, "trusted vendor");
        first.approve(SHA_B, "");
        assertTrue(Files.exists(file), "approving must persist the store");

        // A fresh store reading the same file must see both approvals.
        ExtensionTrustStore reloaded = new ExtensionTrustStore(file);
        assertEquals(2, reloaded.getApprovals().size());
        assertTrue(reloaded.isApproved(SHA_A));
        assertTrue(reloaded.isApproved(SHA_B));

        ExtensionTrustStore.Approval a = find(reloaded.getApprovals(), SHA_A);
        assertNotNull(a);
        assertEquals("trusted vendor", a.getNote());
        assertTrue(a.getApprovedAt() > 0);
    }

    @Test
    void approvalIsWrittenAtomicallySoNoPartialFileIsEverRead() throws IOException {
        Path file = storeFile();
        ExtensionTrustStore store = new ExtensionTrustStore(file);
        store.approve(SHA_A, null);

        // The atomic write leaves no leftover temp file next to the store.
        try (var listing = Files.list(tmp)) {
            long leftovers = listing.filter(p -> p.toString().endsWith(".tmp")).count();
            assertEquals(0, leftovers, "no temp file may be left behind");
        }
        assertTrue(Files.readString(file).contains(SHA_A));
    }

    @Test
    void writtenFileIsReadableJsonWithAFingerprintArray() throws IOException {
        Path file = storeFile();
        new ExtensionTrustStore(file).approve(SHA_A, "note");

        JsonObject parsed = new Gson().fromJson(
                Files.readString(file, StandardCharsets.UTF_8), JsonObject.class);
        assertNotNull(parsed);
        assertNotNull(parsed.get("approvals"));
        assertEquals(1, parsed.getAsJsonArray("approvals").size());
        assertEquals(SHA_A, parsed.getAsJsonArray("approvals").get(0)
                .getAsJsonObject().get("sha256").getAsString());
    }

    // ── Missing and corrupt files ──

    @Test
    void missingFileStartsEmptyRatherThanThrowing() {
        ExtensionTrustStore store = new ExtensionTrustStore(storeFile());

        assertTrue(store.getApprovals().isEmpty());
        assertTrue(store.getApprovedFingerprints().isEmpty());
        assertFalse(store.isApproved(SHA_A));
    }

    @Test
    void corruptFileYieldsAnEmptyStoreNotAnException() throws IOException {
        Path file = storeFile();
        Files.writeString(file, "{ this is not the store format \" ", StandardCharsets.UTF_8);

        ExtensionTrustStore store = new ExtensionTrustStore(file);

        assertNotNull(store);
        assertTrue(store.getApprovals().isEmpty());
        // The store remains usable afterwards.
        store.approve(SHA_A, null);
        assertTrue(store.isApproved(SHA_A));
    }

    @Test
    void entriesThatAreNotObjectsAreIgnoredRatherThanFatal() throws IOException {
        Path file = storeFile();
        Files.writeString(file, """
                {
                  "version": 1,
                  "approvals": ["not-an-object", null]
                }
                """, StandardCharsets.UTF_8);

        ExtensionTrustStore store = new ExtensionTrustStore(file);

        assertTrue(store.getApprovals().isEmpty());
    }

    @Test
    void directoryThatDoesNotExistYetIsCreatedOnSave() {
        Path nested = tmp.resolve("a").resolve("b").resolve("extension_approvals.json");
        ExtensionTrustStore store = new ExtensionTrustStore(nested);

        // Constructing against a not-yet-existing directory must not throw.
        store.approve(SHA_A, null);

        assertTrue(Files.exists(nested));
        assertTrue(new ExtensionTrustStore(nested).isApproved(SHA_A));
    }

    @Test
    void approvalWithoutAnExplicitNoteIsPersistedAsEmpty() throws IOException {
        Path file = storeFile();
        new ExtensionTrustStore(file).approve(SHA_A, null);

        ExtensionTrustStore.Approval approval = find(new ExtensionTrustStore(file)
                .getApprovals(), SHA_A);
        assertNotNull(approval);
        assertEquals("", approval.getNote());
    }
}
