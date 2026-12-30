package com.ironsuite.core.ai;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class AISecurityAssistantTest {

    private HttpServer provider;

    @AfterEach
    void tearDown() {
        if (provider != null) provider.stop(0);
    }

    @Test
    void missingCloudCredentialsUseOfflineRuleBasedGuidance() throws Exception {
        AISecurityAssistant assistant = new AISecurityAssistant(
                AISecurityAssistant.AIConfig.defaultCloud(
                        AISecurityAssistant.Provider.OPENAI, "", "test"));

        AISecurityAssistant.AIResponse response = assistant.ask(
                "The response reflects <script> input and has a 401 status").get(5, TimeUnit.SECONDS);

        assertEquals("Offline Rule-Based Mode", response.provider());
        assertEquals(AISecurityAssistant.AssistantStatus.OFFLINE_RULE_BASED, assistant.getStatus());
        assertTrue(response.content().contains("does not confirm"));
        assertTrue(response.content().contains("authentication"));
        assertFalse(response.content().contains("Bearer "));
    }

    @Test
    void unavailableLocalProviderFallsBackWithoutThrowing() throws Exception {
        AISecurityAssistant assistant = new AISecurityAssistant(new AISecurityAssistant.AIConfig(
                AISecurityAssistant.Mode.LOCAL, "http://127.0.0.1:1", "missing",
                AISecurityAssistant.Provider.OPENAI, "", "", "", 256, 0.2));

        AISecurityAssistant.AIResponse response = assistant.ask("Explain security headers")
                .get(5, TimeUnit.SECONDS);

        assertEquals("Offline Rule-Based Mode", response.provider());
        assertEquals(AISecurityAssistant.AssistantStatus.OFFLINE_RULE_BASED, assistant.getStatus());
        assertTrue(response.content().contains("Content-Security-Policy"));
        assertNotNull(assistant.getLastProviderError());
    }

    @Test
    void successfulLocalProviderRemainsOnline() throws Exception {
        provider = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        provider.createContext("/api/tags", this::respondTags);
        provider.createContext("/api/chat", exchange -> respond(exchange,
                "{\"message\":{\"content\":\"provider response\"},\"eval_count\":7}"));
        provider.start();

        AISecurityAssistant assistant = new AISecurityAssistant(new AISecurityAssistant.AIConfig(
                AISecurityAssistant.Mode.LOCAL,
                "http://127.0.0.1:" + provider.getAddress().getPort(), "test",
                AISecurityAssistant.Provider.OPENAI, "", "", "", 256, 0.2));

        assertTrue(assistant.testConnection());
        AISecurityAssistant.AIResponse response = assistant.ask("hello").get(5, TimeUnit.SECONDS);

        assertEquals("provider response", response.content());
        assertTrue(response.provider().startsWith("Ollama/"));
        assertEquals(AISecurityAssistant.AssistantStatus.ONLINE_AI, assistant.getStatus());
    }

    private void respondTags(HttpExchange exchange) throws java.io.IOException {
        respond(exchange, "{\"models\":[]}");
    }

    private void respond(HttpExchange exchange, String body) throws java.io.IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(200, bytes.length);
        try (var output = exchange.getResponseBody()) {
            output.write(bytes);
        }
    }
}
