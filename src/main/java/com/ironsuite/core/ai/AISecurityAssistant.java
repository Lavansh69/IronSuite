package com.ironsuite.core.ai;

import com.google.gson.*;
import java.io.*;
import java.net.*;
import java.net.http.*;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * AI Security Assistant supporting dual-mode operation:
 * - Local AI via Ollama or compatible endpoints
 * - Cloud AI via OpenAI/Google/Anthropic compatible APIs
 * - Hybrid mode with automatic fallback
 */
public class AISecurityAssistant {

    public enum Provider { OLLAMA, OPENAI, GOOGLE, ANTHROPIC, CUSTOM }
    public enum Mode { LOCAL, CLOUD, HYBRID }
    public enum AssistantStatus { ONLINE_AI, OFFLINE_RULE_BASED, PROVIDER_UNAVAILABLE }

    public record AIConfig(
            Mode mode,
            // Local config
            String ollamaUrl,       // Default: http://localhost:11434
            String localModel,      // Default: llama3
            // Cloud config
            Provider cloudProvider,
            String cloudApiKey,
            String cloudModel,
            String cloudEndpoint,   // Custom endpoint URL
            // Shared
            int maxTokens,
            double temperature
    ) {
        public static AIConfig defaultLocal() {
            return new AIConfig(Mode.LOCAL, "http://localhost:11434", "llama3",
                    Provider.OPENAI, "", "gpt-4o", "", 2048, 0.3);
        }
        public static AIConfig defaultCloud(Provider provider, String apiKey, String model) {
            return new AIConfig(Mode.CLOUD, "http://localhost:11434", "llama3",
                    provider, apiKey, model, "", 4096, 0.3);
        }
    }

    public record ChatMessage(String role, String content) {}
    public record AIResponse(String content, int tokensUsed, long latencyMs, String provider) {}

    public interface AIResponseListener {
        void onChunk(String text);
        void onComplete(AIResponse response);
        void onError(String error);
    }

    private volatile AIConfig config;
    private final HttpClient httpClient;
    private final Gson gson = new GsonBuilder().create();
    private final AtomicInteger totalTokensUsed = new AtomicInteger();
    private volatile AssistantStatus status = AssistantStatus.OFFLINE_RULE_BASED;
    private volatile String lastProviderError = "";

    public AISecurityAssistant() {
        this(AIConfig.defaultLocal());
    }

    public AISecurityAssistant(AIConfig config) {
        this.config = config;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(30))
                .build();
    }

    public void setConfig(AIConfig config) { this.config = config != null ? config : AIConfig.defaultLocal(); }
    public AIConfig getConfig() { return config; }
    public int getTotalTokensUsed() { return totalTokensUsed.get(); }
    public AssistantStatus getStatus() { return status; }
    public String getLastProviderError() { return lastProviderError; }

    // ── Main Chat API ──

    public CompletableFuture<AIResponse> chat(List<ChatMessage> messages) {
        return CompletableFuture.supplyAsync(() -> {
            List<ChatMessage> safeMessages = messages == null ? List.of() : List.copyOf(messages);
            List<Exception> failures = new ArrayList<>();
            AIConfig selected = config;
            try {
                AIResponse response = switch (selected.mode()) {
                    case LOCAL -> chatLocal(safeMessages);
                    case CLOUD -> chatCloud(safeMessages);
                    case HYBRID -> {
                        try {
                            yield chatLocal(safeMessages);
                        } catch (Exception localFailure) {
                            failures.add(localFailure);
                            yield chatCloud(safeMessages);
                        }
                    }
                };
                status = AssistantStatus.ONLINE_AI;
                lastProviderError = "";
                return response;
            } catch (Exception providerFailure) {
                failures.add(providerFailure);
                lastProviderError = safeMessage(providerFailure);
                status = AssistantStatus.PROVIDER_UNAVAILABLE;
                // Offline guidance is deliberately deterministic and does not require a model,
                // credential, network, or background service. It is a fallback, not a claim that
                // a vulnerability has been confirmed.
                return offlineResponse(safeMessages, lastProviderError);
            }
        });
    }

    public CompletableFuture<AIResponse> ask(String question) {
        return chat(List.of(
                new ChatMessage("system", SECURITY_SYSTEM_PROMPT),
                new ChatMessage("user", question)
        ));
    }

    // ── Specialized Security Methods ──

    public CompletableFuture<AIResponse> explainVulnerability(String vulnName, String detail) {
        String prompt = """
                Explain the following vulnerability found during a security assessment:
                
                **Vulnerability:** %s
                **Details:** %s
                
                Please provide:
                1. What this vulnerability means
                2. How an attacker could exploit it
                3. The potential impact
                4. Step-by-step remediation
                5. Code examples showing the fix
                """.formatted(vulnName, detail);
        return ask(prompt);
    }

    public CompletableFuture<AIResponse> validateFinding(String vulnName, String evidence) {
        String prompt = """
                As a security expert, analyze this finding and determine if it's a true positive or false positive:
                
                **Finding:** %s
                **Evidence:**
                ```
                %s
                ```
                
                Respond with:
                1. TRUE POSITIVE or FALSE POSITIVE assessment
                2. Confidence level (HIGH/MEDIUM/LOW)
                3. Reasoning
                4. Additional tests to confirm
                """.formatted(vulnName, evidence);
        return ask(prompt);
    }

    public CompletableFuture<AIResponse> suggestPayloads(String vulnType, String context) {
        String prompt = """
                Suggest specialized payloads to test for %s in this context:
                
                %s
                
                Provide 10 payloads with explanations for each. Include WAF bypass variants.
                Format: one payload per line with explanation after a dash.
                """.formatted(vulnType, context);
        return ask(prompt);
    }

    public CompletableFuture<AIResponse> analyzeAttackSurface(String trafficSummary) {
        String prompt = """
                Analyze the following web application traffic summary and identify the attack surface:
                
                %s
                
                Provide:
                1. High-priority testing areas
                2. Potential vulnerabilities based on the technology stack
                3. Recommended testing methodology
                4. Specific payloads to try
                """.formatted(trafficSummary);
        return ask(prompt);
    }

    public CompletableFuture<AIResponse> generateRemediation(String vulnName, String techStack) {
        String prompt = """
                Generate detailed remediation guidance for: %s
                Technology stack: %s
                
                Include:
                1. Immediate fix (code-level)
                2. Configuration changes
                3. Security headers to add
                4. Testing to verify the fix
                5. Long-term architectural improvements
                """.formatted(vulnName, techStack);
        return ask(prompt);
    }

    // ── Provider Implementations ──

    private AIResponse chatLocal(List<ChatMessage> messages) throws Exception {
        String url = config.ollamaUrl() + "/api/chat";
        JsonObject body = new JsonObject();
        body.addProperty("model", config.localModel());
        body.addProperty("stream", false);
        JsonArray msgs = new JsonArray();
        for (ChatMessage m : messages) {
            JsonObject msg = new JsonObject();
            msg.addProperty("role", m.role());
            msg.addProperty("content", m.content());
            msgs.add(msg);
        }
        body.add("messages", msgs);

        long start = System.currentTimeMillis();
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body.toString()))
                .timeout(Duration.ofSeconds(120))
                .build();

        HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
        long elapsed = System.currentTimeMillis() - start;

        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw new IOException("local provider returned HTTP " + response.statusCode());
        }

        JsonObject resp = JsonParser.parseString(response.body()).getAsJsonObject();
        if (!resp.has("message") || !resp.get("message").isJsonObject()
                || !resp.getAsJsonObject("message").has("content")) {
            throw new IOException("local provider returned a malformed response");
        }
        String content = resp.getAsJsonObject("message").get("content").getAsString();
        int tokens = resp.has("eval_count") ? resp.get("eval_count").getAsInt() : content.length() / 4;
        totalTokensUsed.addAndGet(tokens);

        return new AIResponse(content, tokens, elapsed, "Ollama/" + config.localModel());
    }

    private AIResponse chatCloud(List<ChatMessage> messages) throws Exception {
        if (config.cloudApiKey() == null || config.cloudApiKey().isBlank()) {
            throw new IOException("cloud provider credentials are not configured");
        }
        String url = getCloudEndpoint();
        JsonObject body = buildCloudRequestBody(messages);

        HttpRequest.Builder reqBuilder = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body.toString()))
                .timeout(Duration.ofSeconds(60));

        // Add auth header. Credentials are ALWAYS sent as headers, never in the URL
        // query string, so they cannot leak into proxy/server access logs or Referer.
        switch (config.cloudProvider()) {
            case OPENAI, CUSTOM -> reqBuilder.header("Authorization", "Bearer " + config.cloudApiKey());
            case ANTHROPIC -> {
                reqBuilder.header("x-api-key", config.cloudApiKey());
                reqBuilder.header("anthropic-version", "2023-06-01");
            }
            case GOOGLE -> reqBuilder.header("x-goog-api-key", config.cloudApiKey());
        }

        long start = System.currentTimeMillis();
        HttpResponse<String> response = httpClient.send(reqBuilder.build(), HttpResponse.BodyHandlers.ofString());
        long elapsed = System.currentTimeMillis() - start;

        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw new IOException("cloud provider returned HTTP " + response.statusCode());
        }

        String content = parseCloudResponse(response.body());
        if (content.startsWith("Error:")) {
            throw new IOException(content);
        }
        int tokens = content.length() / 4; // Approximate
        totalTokensUsed.addAndGet(tokens);

        return new AIResponse(content, tokens, elapsed, config.cloudProvider() + "/" + config.cloudModel());
    }

    private String getCloudEndpoint() {
        if (config.cloudEndpoint() != null && !config.cloudEndpoint().isEmpty()) {
            return config.cloudEndpoint();
        }
        return switch (config.cloudProvider()) {
            case OPENAI -> "https://api.openai.com/v1/chat/completions";
            case ANTHROPIC -> "https://api.anthropic.com/v1/messages";
            case GOOGLE -> "https://generativelanguage.googleapis.com/v1/models/" + config.cloudModel() + ":generateContent";
            default -> "https://api.openai.com/v1/chat/completions";
        };
    }

    private JsonObject buildCloudRequestBody(List<ChatMessage> messages) {
        JsonObject body = new JsonObject();
        if (config.cloudProvider() == Provider.ANTHROPIC) {
            body.addProperty("model", config.cloudModel());
            body.addProperty("max_tokens", config.maxTokens());
            String system = messages.stream().filter(m -> m.role().equals("system")).map(ChatMessage::content).findFirst().orElse("");
            if (!system.isEmpty()) body.addProperty("system", system);
            JsonArray msgs = new JsonArray();
            messages.stream().filter(m -> !m.role().equals("system")).forEach(m -> {
                JsonObject msg = new JsonObject();
                msg.addProperty("role", m.role());
                msg.addProperty("content", m.content());
                msgs.add(msg);
            });
            body.add("messages", msgs);
        } else if (config.cloudProvider() == Provider.GOOGLE) {
            JsonArray contents = new JsonArray();
            for (ChatMessage m : messages) {
                JsonObject part = new JsonObject();
                part.addProperty("role", m.role().equals("assistant") ? "model" : "user");
                JsonArray parts = new JsonArray();
                JsonObject textPart = new JsonObject();
                textPart.addProperty("text", m.content());
                parts.add(textPart);
                part.add("parts", parts);
                contents.add(part);
            }
            body.add("contents", contents);
        } else { // OpenAI-compatible
            body.addProperty("model", config.cloudModel());
            body.addProperty("max_tokens", config.maxTokens());
            body.addProperty("temperature", config.temperature());
            JsonArray msgs = new JsonArray();
            for (ChatMessage m : messages) {
                JsonObject msg = new JsonObject();
                msg.addProperty("role", m.role());
                msg.addProperty("content", m.content());
                msgs.add(msg);
            }
            body.add("messages", msgs);
        }
        return body;
    }

    private String parseCloudResponse(String responseBody) {
        try {
            JsonObject resp = JsonParser.parseString(responseBody).getAsJsonObject();
            if (resp.has("choices")) { // OpenAI
                return resp.getAsJsonArray("choices").get(0).getAsJsonObject()
                        .getAsJsonObject("message").get("content").getAsString();
            } else if (resp.has("content")) { // Anthropic
                return resp.getAsJsonArray("content").get(0).getAsJsonObject()
                        .get("text").getAsString();
            } else if (resp.has("candidates")) { // Google
                return resp.getAsJsonArray("candidates").get(0).getAsJsonObject()
                        .getAsJsonObject("content").getAsJsonArray("parts").get(0)
                        .getAsJsonObject().get("text").getAsString();
            }
            return "Error: Unexpected response format: " + responseBody.substring(0, Math.min(200, responseBody.length()));
        } catch (Exception e) {
            return "Error parsing AI response: " + e.getMessage();
        }
    }

    public boolean testConnection() {
        try {
            if (config.mode() == Mode.LOCAL || config.mode() == Mode.HYBRID) {
                HttpRequest req = HttpRequest.newBuilder()
                        .uri(URI.create(config.ollamaUrl() + "/api/tags"))
                        .GET().timeout(Duration.ofSeconds(5)).build();
                HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
                boolean available = resp.statusCode() == 200;
                status = available ? AssistantStatus.ONLINE_AI : AssistantStatus.PROVIDER_UNAVAILABLE;
                return available;
            }
            boolean configured = config.cloudApiKey() != null && !config.cloudApiKey().isBlank();
            status = configured ? AssistantStatus.ONLINE_AI : AssistantStatus.OFFLINE_RULE_BASED;
            return configured;
        } catch (Exception e) {
            lastProviderError = safeMessage(e);
            status = AssistantStatus.PROVIDER_UNAVAILABLE;
            return false;
        }
    }

    private AIResponse offlineResponse(List<ChatMessage> messages, String reason) {
        long start = System.currentTimeMillis();
        status = AssistantStatus.OFFLINE_RULE_BASED;
        String question = messages.stream()
                .filter(m -> "user".equalsIgnoreCase(m.role()))
                .reduce((first, second) -> second)
                .map(ChatMessage::content)
                .orElse("");
        String lower = question.toLowerCase(Locale.ROOT);
        StringBuilder answer = new StringBuilder();
        answer.append("Offline Rule-Based Mode\n\n");
        answer.append("Confirmed observations:\n");
        if (lower.matches(".*\\b(401|unauthorized|authentication|login|cookie|session)\\b.*")) {
            answer.append("• The supplied context mentions authentication or session handling. Check status codes, cookie flags, session expiry, and whether authorization is enforced server-side.\n");
        } else if (lower.matches(".*\\b(403|forbidden|authorization|access control|idor)\\b.*")) {
            answer.append("• The supplied context mentions authorization. Compare access decisions for users with different roles and object identifiers.\n");
        } else if (lower.matches(".*\\b(2\\d\\d|3\\d\\d|4\\d\\d|5\\d\\d)\\b.*")) {
            answer.append("• An HTTP status code was mentioned; its meaning depends on the complete response and request context.\n");
        } else {
            answer.append("• No provider-backed assertion was made. Review the supplied request, response, and scanner evidence directly.\n");
        }
        answer.append("\nPotential security issues to review:\n");
        if (lower.matches(".*(sql|select|union|or 1=1|\\bsqli\\b).*")) {
            answer.append("• SQL-injection-like input was detected heuristically. Use parameterized queries and verify with a controlled, non-destructive test; this alone does not confirm SQL injection.\n");
        }
        if (lower.matches(".*(<script|javascript:|xss|cross.site scripting).*")) {
            answer.append("• XSS-like input was detected heuristically. Verify context-sensitive output encoding and Content-Security-Policy behavior; reflection alone does not confirm a vulnerability.\n");
        }
        if (lower.matches(".*(url|redirect|callback|next|return|redirect_uri).*")) {
            answer.append("• A redirect or URL parameter is present. Validate allowed schemes and destinations and reject ambiguous parsing.\n");
        }
        answer.append("• Missing or weak security headers are worth reviewing: Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options, Referrer-Policy, and frame protections.\n");
        answer.append("\nHeuristic recommendations:\n");
        answer.append("• Reproduce important findings with a minimal local request and compare a baseline response with the test response.\n");
        answer.append("• Treat scanner matches as potential issues until impact and exploitability are independently verified.\n");
        answer.append("• Avoid placing credentials or sensitive response bodies in logs or issue descriptions.\n");
        if (reason != null && !reason.isBlank()) {
            answer.append("\nProvider status: unavailable (offline analysis used).\n");
        }
        int tokens = Math.max(1, answer.length() / 4);
        totalTokensUsed.addAndGet(tokens);
        return new AIResponse(answer.toString(), tokens, System.currentTimeMillis() - start,
                "Offline Rule-Based Mode");
    }

    private static String safeMessage(Throwable error) {
        Throwable current = error;
        while (current.getCause() != null && current.getCause() != current) current = current.getCause();
        String message = current.getMessage();
        return message == null || message.isBlank() ? current.getClass().getSimpleName() : message;
    }

    private static final String SECURITY_SYSTEM_PROMPT = """
            You are an expert web application security analyst integrated into IronSuite, \
            a professional security testing platform. Provide detailed, technical, and actionable \
            security advice. When analyzing vulnerabilities, include CWE IDs, CVSS scores, and \
            specific remediation code examples. Be concise but thorough.""";
}
