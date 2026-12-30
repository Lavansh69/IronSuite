package com.ironsuite.core;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Workspace organization engine — notes, findings, and evidence management.
 */
public class OrganizerStore {

    public enum FindingStatus { NEW, CONFIRMED, FALSE_POSITIVE, FIXED, ACCEPTED }

    public record Note(long id, String title, String content, String category,
                       List<String> tags, long created, long modified) {}

    public record Finding(long id, String title, String description, String severity,
                          FindingStatus status, String cweId, double cvssScore, String url,
                          String remediation, String notes, long created, long modified) {}

    private final ConcurrentHashMap<Long, Note> notesMap = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<Long, Finding> findingsMap = new ConcurrentHashMap<>();
    private final AtomicLong noteIdGen = new AtomicLong(1);
    private final AtomicLong findingIdGen = new AtomicLong(1);
    private static volatile OrganizerStore instance;

    /**
     * Optional write-through backing store. When set, every mutation is mirrored to the project
     * database so workspace data survives a restart. Null (the default) keeps the store in memory
     * only, which is how unit tests use it.
     */
    private volatile ProjectDatabase persistence;

    private OrganizerStore() {}

    public static OrganizerStore getInstance() {
        if (instance == null) {
            synchronized (OrganizerStore.class) {
                if (instance == null) instance = new OrganizerStore();
            }
        }
        return instance;
    }

    /**
     * Discards the singleton instance so the next {@link #getInstance()} starts empty. Tests only:
     * the store is shared process-wide, and a test of persistence or of a panel that renders the
     * store needs to control what is loaded independently of whatever earlier tests left behind.
     * Public so a UI test can reach it from a different package than the core one.
     */
    public static void resetForTesting() {
        synchronized (OrganizerStore.class) {
            instance = null;
        }
    }

    /**
     * Attaches a project database and loads the notes and findings already stored in it. ID
     * generators are advanced past the loaded IDs so a new item can never be assigned the ID of a
     * persisted one. Safe to call once, at startup.
     */
    public synchronized void setPersistence(ProjectDatabase db) {
        this.persistence = db;
        if (db == null) {
            return;
        }
        for (Note n : db.loadNotes()) {
            notesMap.put(n.id(), n);
        }
        for (Finding f : db.loadFindings()) {
            findingsMap.put(f.id(), f);
        }
        advanceIdGenerator(noteIdGen, notesMap.keySet());
        advanceIdGenerator(findingIdGen, findingsMap.keySet());
    }

    private static void advanceIdGenerator(AtomicLong generator, java.util.Set<Long> usedIds) {
        long highest = 0;
        for (long id : usedIds) {
            if (id > highest) highest = id;
        }
        long target = highest + 1;
        long current;
        do {
            current = generator.get();
        } while (target > current && generator.compareAndSet(current, target));
    }

    private void persist(Note note) {
        if (persistence != null) persistence.saveNote(note);
    }

    private void persist(Finding finding) {
        if (persistence != null) persistence.saveFinding(finding);
    }

    private void unpersistNote(long id) {
        if (persistence != null) persistence.deleteNote(id);
    }

    private void unpersistFinding(long id) {
        if (persistence != null) persistence.deleteFinding(id);
    }

    // Notes CRUD
    public Note addNote(String title, String content, String category, List<String> tags) {
        long now = System.currentTimeMillis();
        Note n = new Note(noteIdGen.getAndIncrement(), title, content, category, tags, now, now);
        notesMap.put(n.id(), n);
        persist(n);
        return n;
    }
    public Note getNote(long id) { return notesMap.get(id); }
    public Note updateNote(long id, String title, String content, String category, List<String> tags) {
        Note old = notesMap.get(id);
        if (old == null) return null;
        Note updated = new Note(id, title, content, category, tags, old.created(), System.currentTimeMillis());
        notesMap.put(id, updated);
        persist(updated);
        return updated;
    }
    public void deleteNote(long id) {
        notesMap.remove(id);
        unpersistNote(id);
    }
    public List<Note> getAllNotes() { return new ArrayList<>(notesMap.values()); }
    public List<Note> searchNotes(String keyword) {
        String lower = keyword.toLowerCase();
        return notesMap.values().stream().filter(n ->
                n.title().toLowerCase().contains(lower) || n.content().toLowerCase().contains(lower)
        ).toList();
    }

    // Findings CRUD
    public Finding addFinding(String title, String desc, String severity, String cweId, double cvss, String url, String remediation) {
        long now = System.currentTimeMillis();
        Finding f = new Finding(findingIdGen.getAndIncrement(), title, desc, severity,
                FindingStatus.NEW, cweId, cvss, url, remediation, "", now, now);
        findingsMap.put(f.id(), f);
        persist(f);
        return f;
    }
    public Finding getFinding(long id) { return findingsMap.get(id); }
    public Finding updateFindingStatus(long id, FindingStatus status) {
        Finding old = findingsMap.get(id);
        if (old == null) return null;
        Finding updated = new Finding(id, old.title(), old.description(), old.severity(), status,
                old.cweId(), old.cvssScore(), old.url(), old.remediation(), old.notes(), old.created(), System.currentTimeMillis());
        findingsMap.put(id, updated);
        persist(updated);
        return updated;
    }

    /** Updates every editable field of a finding, keeping its ID, status and audit timestamps. */
    public Finding updateFinding(long id, String title, String description, String severity,
                                 String cweId, double cvss, String url, String remediation, String notes) {
        Finding old = findingsMap.get(id);
        if (old == null) return null;
        Finding updated = new Finding(id, title, description, severity, old.status(),
                cweId, cvss, url, remediation, notes, old.created(), System.currentTimeMillis());
        findingsMap.put(id, updated);
        persist(updated);
        return updated;
    }
    public void deleteFinding(long id) {
        findingsMap.remove(id);
        unpersistFinding(id);
    }
    public List<Finding> getAllFindings() { return new ArrayList<>(findingsMap.values()); }
    public List<Finding> getFindingsBySeverity(String severity) {
        return findingsMap.values().stream().filter(f -> f.severity().equals(severity)).toList();
    }
    public List<Finding> getFindingsByStatus(FindingStatus status) {
        return findingsMap.values().stream().filter(f -> f.status() == status).toList();
    }

    // Export
    public String exportAsJson() {
        Map<String, Object> data = Map.of("notes", getAllNotes(), "findings", getAllFindings());
        return new GsonBuilder().setPrettyPrinting().create().toJson(data);
    }
}
