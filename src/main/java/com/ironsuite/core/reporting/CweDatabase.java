package com.ironsuite.core.reporting;

import com.google.gson.*;
import com.google.gson.reflect.TypeToken;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * CWE (Common Weakness Enumeration) database providing vulnerability
 * classification, descriptions, and mapping for professional reports.
 */
public class CweDatabase {

    public record CweEntry(
            int id,
            String name,
            String description,
            String extendedDescription,
            String likelihood,
            String severity,
            List<String> relatedCwes,
            List<String> mitigations
    ) {
        public String cweId() { return "CWE-" + id; }
    }

    private final Map<Integer, CweEntry> entries = new LinkedHashMap<>();
    private static volatile CweDatabase instance;

    private CweDatabase() {
        loadDatabase();
    }

    public static CweDatabase getInstance() {
        if (instance == null) {
            synchronized (CweDatabase.class) {
                if (instance == null) {
                    instance = new CweDatabase();
                }
            }
        }
        return instance;
    }

    private void loadDatabase() {
        try {
            InputStream is = getClass().getResourceAsStream("/cwe-database.json");
            if (is != null) {
                InputStreamReader reader = new InputStreamReader(is, StandardCharsets.UTF_8);
                JsonArray arr = JsonParser.parseReader(reader).getAsJsonArray();
                reader.close();
                for (JsonElement elem : arr) {
                    JsonObject obj = elem.getAsJsonObject();
                    CweEntry entry = parseCweEntry(obj);
                    entries.put(entry.id(), entry);
                }
            } else {
                loadBuiltInEntries();
            }
        } catch (Exception e) {
            System.err.println("[CweDatabase] Error loading: " + e.getMessage());
            loadBuiltInEntries();
        }
        System.out.println("[CweDatabase] Loaded " + entries.size() + " CWE entries");
    }

    private CweEntry parseCweEntry(JsonObject obj) {
        int id = obj.get("id").getAsInt();
        String name = obj.get("name").getAsString();
        String desc = obj.has("description") ? obj.get("description").getAsString() : "";
        String extDesc = obj.has("extendedDescription") ? obj.get("extendedDescription").getAsString() : "";
        String likelihood = obj.has("likelihood") ? obj.get("likelihood").getAsString() : "Unknown";
        String severity = obj.has("severity") ? obj.get("severity").getAsString() : "Unknown";
        List<String> related = new ArrayList<>();
        if (obj.has("relatedCwes")) {
            for (JsonElement e : obj.getAsJsonArray("relatedCwes")) related.add(e.getAsString());
        }
        List<String> mitigations = new ArrayList<>();
        if (obj.has("mitigations")) {
            for (JsonElement e : obj.getAsJsonArray("mitigations")) mitigations.add(e.getAsString());
        }
        return new CweEntry(id, name, desc, extDesc, likelihood, severity, related, mitigations);
    }

    private void loadBuiltInEntries() {
        add(22, "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
                "The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize special elements that can resolve to a location outside of that directory.");
        add(78, "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
                "The product constructs all or part of an OS command using externally-influenced input, but does not properly neutralize special elements that could modify the intended OS command.");
        add(79, "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
                "The product does not neutralize or incorrectly neutralizes user-controllable input before it is placed in output that is used as a web page that is served to other users.");
        add(89, "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
                "The product constructs all or part of an SQL command using externally-influenced input, but does not properly neutralize special elements that could modify the intended SQL command.");
        add(93, "Improper Neutralization of CRLF Sequences ('CRLF Injection')",
                "The product uses CRLF (carriage return line feed) as a special delimiter, but does not properly neutralize CRLF sequences from input.");
        add(98, "Improper Control of Filename for Include/Require Statement in PHP Program",
                "The product allows user-controlled input in include() or require() statements.");
        add(200, "Exposure of Sensitive Information to an Unauthorized Actor",
                "The product exposes sensitive information to an actor that is not explicitly authorized to have access to that information.");
        add(345, "Insufficient Verification of Data Authenticity",
                "The product does not sufficiently verify the origin or authenticity of data, in a way that causes it to accept invalid data.");
        add(349, "Acceptance of Extraneous Untrusted Data With Trusted Data",
                "The product does not properly distinguish between trusted and untrusted data when caching.");
        add(434, "Unrestricted Upload of File with Dangerous Type",
                "The product allows the attacker to upload or transfer files of dangerous types that can be automatically processed within the product's environment.");
        add(444, "Inconsistent Interpretation of HTTP Requests ('HTTP Request/Response Smuggling')",
                "The product acts as an intermediary HTTP agent and misinterprets a request or response due to different interpretations of the protocol.");
        add(601, "URL Redirection to Untrusted Site ('Open Redirect')",
                "A web application accepts a user-controlled input that specifies a link to an external site, and uses that link in a Redirect.");
        add(611, "Improper Restriction of XML External Entity Reference",
                "The product processes an XML document that can contain XML entities with URIs that resolve to documents outside of the intended sphere of control.");
        add(614, "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute",
                "The Secure attribute for sensitive cookies is not set, which could cause the user agent to send those cookies in plaintext over an HTTP session.");
        add(639, "Authorization Bypass Through User-Controlled Key",
                "The system's authorization functionality does not prevent one user from gaining access to another user's data by modifying key values.");
        add(644, "Improper Neutralization of HTTP Headers for Scripting Syntax",
                "The product does not neutralize web scripting syntax in HTTP headers that can be used by web browser components that process HTTP headers.");
        add(693, "Protection Mechanism Failure",
                "The product does not use or incorrectly uses a protection mechanism that provides sufficient defense against directed attacks.");
        add(918, "Server-Side Request Forgery (SSRF)",
                "The web server receives a URL or similar request from an upstream component and retrieves the contents of this URL, but does not sufficiently ensure that the request is being sent to the expected destination.");
        add(942, "Permissive Cross-domain Policy with Untrusted Domains",
                "The product uses a cross-domain policy file that includes domains that should not be trusted.");
        add(943, "Improper Neutralization of Special Elements in Data Query Logic",
                "The product does not properly neutralize special elements used in NoSQL query logic.");
        add(1021, "Improper Restriction of Rendered UI Layers or Frames",
                "The web application does not restrict or incorrectly restricts frame objects or UI layers that belong to another application or domain.");
        add(1321, "Improperly Controlled Modification of Object Prototype Attributes ('Prototype Pollution')",
                "The product receives input from an upstream component that specifies attributes that are to be initialized or updated in an object, but does not properly control modifications to the object's prototype.");
        add(1336, "Improper Neutralization of Special Elements Used in a Template Engine",
                "The product uses a template engine to insert or process externally-influenced input, but does not properly neutralize special elements or syntax that can be interpreted as template directives.");
    }

    private void add(int id, String name, String desc) {
        entries.put(id, new CweEntry(id, name, desc, "", "Unknown", "Unknown", List.of(), List.of()));
    }

    // Public API
    public CweEntry get(int cweId) { return entries.get(cweId); }
    public CweEntry get(String cweIdStr) {
        try {
            int id = Integer.parseInt(cweIdStr.replaceAll("[^0-9]", ""));
            return entries.get(id);
        } catch (NumberFormatException e) { return null; }
    }
    public Map<Integer, CweEntry> getAll() { return Collections.unmodifiableMap(entries); }
    public int size() { return entries.size(); }

    public List<CweEntry> search(String keyword) {
        String lower = keyword.toLowerCase();
        return entries.values().stream()
                .filter(e -> e.name().toLowerCase().contains(lower) ||
                        e.description().toLowerCase().contains(lower) ||
                        e.cweId().toLowerCase().contains(lower))
                .toList();
    }
}
