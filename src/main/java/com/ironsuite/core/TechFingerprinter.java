package com.ironsuite.core;

import com.google.gson.*;
import com.google.gson.reflect.TypeToken;

import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Technology fingerprinting engine that identifies backend frameworks,
 * CMS platforms, JavaScript libraries, server software, and other
 * technologies based on HTTP response analysis.
 */
public class TechFingerprinter {

    /**
     * Represents a matched technology with confidence score.
     */
    public static class TechMatch {
        private final String name;
        private final String category;
        private String version;
        private double confidence;
        private final List<String> evidences = new ArrayList<>();

        public TechMatch(String name, String category, double confidence) {
            this.name = name;
            this.category = category;
            this.confidence = confidence;
        }

        public String getName() { return name; }
        public String getCategory() { return category; }
        public String getVersion() { return version; }
        public void setVersion(String version) { this.version = version; }
        public double getConfidence() { return confidence; }
        public void setConfidence(double confidence) { this.confidence = confidence; }
        public List<String> getEvidences() { return evidences; }
        public void addEvidence(String evidence) { evidences.add(evidence); }

        @Override
        public String toString() {
            return name + (version != null ? " " + version : "") +
                    " (" + category + ", " + Math.round(confidence * 100) + "%)";
        }
    }

    /**
     * Internal representation of a fingerprint pattern definition.
     */
    private static class FingerprintDef {
        String name;
        String category;
        List<PatternDef> patterns = new ArrayList<>();
        String versionRegex;
    }

    private static class PatternDef {
        String type; // "header", "body", "cookie", "meta", "script", "url"
        String key;  // header name or meta attribute
        Pattern regex;
    }

    private final List<FingerprintDef> fingerprints = new ArrayList<>();

    public TechFingerprinter() {
        loadFingerprints();
    }

    /**
     * Loads technology fingerprint patterns from the embedded JSON resource.
     */
    private void loadFingerprints() {
        try {
            InputStream is = getClass().getResourceAsStream("/fingerprints/tech-patterns.json");
            if (is == null) {
                System.err.println("[TechFingerprinter] Fingerprint database not found, using built-in rules");
                loadBuiltInFingerprints();
                return;
            }

            InputStreamReader reader = new InputStreamReader(is, StandardCharsets.UTF_8);
            JsonArray arr = JsonParser.parseReader(reader).getAsJsonArray();
            reader.close();

            for (JsonElement elem : arr) {
                JsonObject obj = elem.getAsJsonObject();
                FingerprintDef def = new FingerprintDef();
                def.name = obj.get("name").getAsString();
                def.category = obj.get("category").getAsString();

                if (obj.has("version_regex") && !obj.get("version_regex").isJsonNull()) {
                    def.versionRegex = obj.get("version_regex").getAsString();
                }

                if (obj.has("patterns")) {
                    for (JsonElement pElem : obj.getAsJsonArray("patterns")) {
                        JsonObject pObj = pElem.getAsJsonObject();
                        PatternDef pDef = new PatternDef();
                        pDef.type = pObj.get("type").getAsString();
                        if (pObj.has("key") && !pObj.get("key").isJsonNull()) {
                            pDef.key = pObj.get("key").getAsString();
                        }
                        try {
                            pDef.regex = Pattern.compile(pObj.get("regex").getAsString(),
                                    Pattern.CASE_INSENSITIVE);
                        } catch (Exception e) {
                            System.err.println("[TechFingerprinter] Invalid regex for " +
                                    def.name + ": " + e.getMessage());
                            continue;
                        }
                        def.patterns.add(pDef);
                    }
                }

                fingerprints.add(def);
            }

            System.out.println("[TechFingerprinter] Loaded " + fingerprints.size() + " fingerprint definitions");

        } catch (Exception e) {
            System.err.println("[TechFingerprinter] Error loading fingerprints: " + e.getMessage());
            loadBuiltInFingerprints();
        }
    }

    /**
     * Fallback built-in fingerprints in case the JSON resource isn't available.
     */
    private void loadBuiltInFingerprints() {
        addBuiltIn("Apache", "server", "Server", "Apache");
        addBuiltIn("Nginx", "server", "Server", "nginx");
        addBuiltIn("IIS", "server", "Server", "Microsoft-IIS");
        addBuiltIn("PHP", "language", "X-Powered-By", "PHP");
        addBuiltIn("ASP.NET", "framework", "X-Powered-By", "ASP\\.NET");
        addBuiltIn("Express", "framework", "X-Powered-By", "Express");
        addBuiltIn("WordPress", "cms", null, "wp-content|wp-includes|WordPress");
        addBuiltIn("Drupal", "cms", null, "Drupal|drupal\\.js");
        addBuiltIn("jQuery", "library", null, "jquery[.-]\\d");
        addBuiltIn("React", "library", null, "__REACT|react\\.production|_reactRoot");
        addBuiltIn("Angular", "framework", null, "ng-app|ng-controller|angular\\.js");
        addBuiltIn("Vue.js", "framework", null, "vue\\.js|Vue\\.component|__vue__");
        addBuiltIn("Bootstrap", "library", null, "bootstrap\\.min\\.(css|js)");
        addBuiltIn("Cloudflare", "cdn", "Server", "cloudflare");
        addBuiltIn("Spring", "framework", null, "X-Application-Context|Whitelabel Error Page");
    }

    private void addBuiltIn(String name, String category, String headerKey, String regex) {
        FingerprintDef def = new FingerprintDef();
        def.name = name;
        def.category = category;
        PatternDef pDef = new PatternDef();
        pDef.type = headerKey != null ? "header" : "body";
        pDef.key = headerKey;
        pDef.regex = Pattern.compile(regex, Pattern.CASE_INSENSITIVE);
        def.patterns.add(pDef);
        fingerprints.add(def);
    }

    /**
     * Analyzes an HTTP request/response pair to identify technologies.
     * Returns a list of matched technologies with confidence scores.
     */
    public List<TechMatch> analyze(HttpRequestResponse reqResp) {
        Map<String, TechMatch> matched = new LinkedHashMap<>();

        if (reqResp == null) return Collections.emptyList();

        Map<String, List<String>> headers = reqResp.getResponseHeaders();
        byte[] bodyBytes = reqResp.getResponseBody();
        String body = bodyBytes != null ? new String(bodyBytes, StandardCharsets.UTF_8) : "";
        String url = reqResp.getUrl() != null ? reqResp.getUrl() : "";

        for (FingerprintDef def : fingerprints) {
            boolean anyMatch = false;
            int matchedPatterns = 0;

            for (PatternDef pDef : def.patterns) {
                boolean patternMatched = false;
                String matchedText = null;

                switch (pDef.type.toLowerCase()) {
                    case "header" -> {
                        if (headers != null && pDef.key != null) {
                            for (Map.Entry<String, List<String>> h : headers.entrySet()) {
                                if (h.getKey() != null &&
                                        h.getKey().equalsIgnoreCase(pDef.key)) {
                                    for (String val : h.getValue()) {
                                        Matcher m = pDef.regex.matcher(val);
                                        if (m.find()) {
                                            patternMatched = true;
                                            matchedText = pDef.key + ": " + val;
                                            break;
                                        }
                                    }
                                }
                                if (patternMatched) break;
                            }
                        }
                    }
                    case "body" -> {
                        if (!body.isEmpty()) {
                            // Limit search to first 500KB for performance
                            String searchBody = body.length() > 500_000 ?
                                    body.substring(0, 500_000) : body;
                            Matcher m = pDef.regex.matcher(searchBody);
                            if (m.find()) {
                                patternMatched = true;
                                matchedText = "Body match: " + truncate(m.group(), 80);
                            }
                        }
                    }
                    case "cookie" -> {
                        if (headers != null) {
                            for (Map.Entry<String, List<String>> h : headers.entrySet()) {
                                if (h.getKey() != null &&
                                        h.getKey().equalsIgnoreCase("Set-Cookie")) {
                                    for (String val : h.getValue()) {
                                        Matcher m = pDef.regex.matcher(val);
                                        if (m.find()) {
                                            patternMatched = true;
                                            matchedText = "Cookie: " + truncate(val, 80);
                                            break;
                                        }
                                    }
                                }
                                if (patternMatched) break;
                            }
                        }
                    }
                    case "meta" -> {
                        if (!body.isEmpty()) {
                            Matcher m = pDef.regex.matcher(body);
                            if (m.find()) {
                                patternMatched = true;
                                matchedText = "Meta: " + truncate(m.group(), 80);
                            }
                        }
                    }
                    case "script" -> {
                        if (!body.isEmpty()) {
                            Matcher m = pDef.regex.matcher(body);
                            if (m.find()) {
                                patternMatched = true;
                                matchedText = "Script: " + truncate(m.group(), 80);
                            }
                        }
                    }
                    case "url" -> {
                        Matcher m = pDef.regex.matcher(url);
                        if (m.find()) {
                            patternMatched = true;
                            matchedText = "URL: " + truncate(m.group(), 80);
                        }
                    }
                }

                if (patternMatched) {
                    matchedPatterns++;
                    anyMatch = true;

                    TechMatch tech = matched.computeIfAbsent(def.name,
                            k -> new TechMatch(def.name, def.category, 0));
                    if (matchedText != null) {
                        tech.addEvidence(matchedText);
                    }
                }
            }

            if (anyMatch) {
                TechMatch tech = matched.get(def.name);
                // Confidence based on percentage of patterns matched
                double conf = def.patterns.isEmpty() ? 0.5 :
                        (double) matchedPatterns / def.patterns.size();
                // Header matches are more reliable
                tech.setConfidence(Math.min(1.0, conf + 0.2));

                // Try version extraction
                if (def.versionRegex != null) {
                    try {
                        Pattern vPat = Pattern.compile(def.versionRegex, Pattern.CASE_INSENSITIVE);
                        // Check headers first
                        if (headers != null) {
                            for (List<String> vals : headers.values()) {
                                for (String val : vals) {
                                    Matcher vm = vPat.matcher(val);
                                    if (vm.find() && vm.groupCount() > 0) {
                                        tech.setVersion(vm.group(1));
                                    }
                                }
                            }
                        }
                        // Then body
                        if (tech.getVersion() == null && !body.isEmpty()) {
                            Matcher vm = vPat.matcher(body.substring(0,
                                    Math.min(body.length(), 100_000)));
                            if (vm.find() && vm.groupCount() > 0) {
                                tech.setVersion(vm.group(1));
                            }
                        }
                    } catch (Exception e) { /* ignore version extraction errors */ }
                }
            }
        }

        return new ArrayList<>(matched.values());
    }

    /**
     * Returns all loaded fingerprint definition names grouped by category.
     */
    public Map<String, List<String>> getAvailableFingerprints() {
        Map<String, List<String>> byCategory = new TreeMap<>();
        for (FingerprintDef def : fingerprints) {
            byCategory.computeIfAbsent(def.category, k -> new ArrayList<>()).add(def.name);
        }
        return byCategory;
    }

    public int getFingerprrintCount() {
        return fingerprints.size();
    }

    private String truncate(String s, int maxLen) {
        if (s == null) return "";
        return s.length() <= maxLen ? s : s.substring(0, maxLen) + "...";
    }
}
