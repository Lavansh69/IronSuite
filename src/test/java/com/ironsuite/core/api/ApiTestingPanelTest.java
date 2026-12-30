package com.ironsuite.core.api;

import org.junit.jupiter.api.Test;

import javax.swing.*;
import java.lang.reflect.InvocationTargetException;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Verifies the API Testing panel's UI actually reaches its backend. Buttons must carry listeners
 * (an unwired button is the classic fake-success failure), and selecting an endpoint must produce a
 * real rendered request through {@link ApiImporter#generateRequest} — the panel's core action path.
 * <p>
 * Everything runs on the EDT via {@code invokeAndWait}; results are captured into a holder and
 * asserted outside the lambda so an assertion failure is reported instead of surfacing as an
 * {@link InvocationTargetException}. No test touches the network: {@code loadSpec} and the
 * selection listener build state locally, and the send/fuzz/scan jobs are never started.
 */
class ApiTestingPanelTest {

    private static final String SPEC = """
            {
              "openapi": "3.0.3",
              "info": { "title": "Pet Store", "version": "1.0" },
              "servers": [ { "url": "https://api.example.com/v1" } ],
              "paths": {
                "/pets": {
                  "get": {
                    "summary": "List pets",
                    "operationId": "listPets",
                    "parameters": [
                      { "name": "limit", "in": "query", "schema": { "type": "integer" } }
                    ]
                  },
                  "post": {
                    "summary": "Create a pet",
                    "requestBody": {
                      "content": {
                        "application/json": { "schema": { "type": "object" } }
                      }
                    }
                  }
                },
                "/pets/{petId}": {
                  "get": { "summary": "One pet" }
                }
              }
            }
            """;

    private static ApiImporter.ApiSpec importSpec() {
        return new ApiImporter().importOpenApiJson(SPEC);
    }

    /** Runs a panel action on the EDT and hands the result back to the calling thread. */
    private static <T> T onEdt(java.util.concurrent.Callable<T> action) throws Exception {
        AtomicReference<T> result = new AtomicReference<>();
        AtomicReference<Throwable> error = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            try {
                result.set(action.call());
            } catch (Throwable t) {
                error.set(t);
            }
        });
        if (error.get() != null) {
            throw new AssertionError("panel action failed on the EDT: " + error.get(), error.get());
        }
        return result.get();
    }

    @Test
    void actionButtonsAreWiredAndStopStartsDisabled() throws Exception {
        assertAll("every action button must reach the backend",
                () -> assertTrue(onEdt(() -> new ApiTestingPanel().sendButton.getActionListeners().length > 0),
                        "Send must have an action listener"),
                () -> assertTrue(onEdt(() -> new ApiTestingPanel().fuzzAll.getActionListeners().length > 0),
                        "Fuzz All Endpoints must have an action listener"),
                () -> assertTrue(onEdt(() -> new ApiTestingPanel().scanAll.getActionListeners().length > 0),
                        "Scan All Endpoints must have an action listener"),
                () -> assertTrue(onEdt(() -> new ApiTestingPanel().stopButton.getActionListeners().length > 0),
                        "Stop must have an action listener"));
    }

    @Test
    void stopStartsDisabledAndActionsStartEnabled() throws Exception {
        boolean[] states = new boolean[5];
        onEdt(() -> {
            ApiTestingPanel p = new ApiTestingPanel();
            states[0] = p.stopButton.isEnabled();
            states[1] = p.sendButton.isEnabled();
            states[2] = p.fuzzAll.isEnabled();
            states[3] = p.scanAll.isEnabled();
            // An idle panel must not look like it has something running.
            return states[4] = "Idle".equals(p.progressBar.getString());
        });
        assertFalse(states[0], "Stop must be disabled while no job is running");
        assertTrue(states[1] && states[2] && states[3],
                "Send/Fuzz/Scan must be enabled while no job is running");
        assertTrue(states[4], "the progress bar must read Idle on a fresh panel");
    }

    @Test
    void loadingASpecPopulatesTheEndpointTableAndSummary() throws Exception {
        int[] rows = new int[1];
        String[] summary = new String[1];
        onEdt(() -> {
            ApiTestingPanel p = new ApiTestingPanel();
            p.loadSpec(importSpec());
            rows[0] = p.endpointModel.getRowCount();
            summary[0] = p.summaryArea.getText();
            return null;
        });
        assertEquals(3, rows[0], "two operations on /pets plus /pets/{petId}");
        assertTrue(summary[0].contains("Pet Store"), "the summary must name the spec: " + summary[0]);
    }

    @Test
    void selectingAnEndpointRendersTheRequestThatWillBeSent() throws Exception {
        String[] rendered = new String[1];
        onEdt(() -> {
            ApiTestingPanel p = new ApiTestingPanel();
            p.loadSpec(importSpec());
            // Selecting row 1 (POST /pets) must build a request with a JSON body.
            p.endpointTable.getSelectionModel().setSelectionInterval(1, 1);
            rendered[0] = p.requestArea.getText();
            return null;
        });
        assertNotNull(rendered[0]);
        // The header line names the method and URL the operator is about to send.
        assertTrue(rendered[0].startsWith("POST https://api.example.com/v1/pets"),
                "rendered request must show method and absolute URL: " + rendered[0]);
        assertTrue(rendered[0].contains("Content-Type: application/json"),
                "a POST with a request body must set the content type: " + rendered[0]);
    }

    @Test
    void selectingAQueryEndpointCarriesTheParameterIntoTheRequest() throws Exception {
        String[] rendered = new String[1];
        onEdt(() -> {
            ApiTestingPanel p = new ApiTestingPanel();
            p.loadSpec(importSpec());
            p.endpointTable.getSelectionModel().setSelectionInterval(0, 0);
            rendered[0] = p.requestArea.getText();
            return null;
        });
        assertNotNull(rendered[0]);
        assertTrue(rendered[0].startsWith("GET https://api.example.com/v1/pets"),
                "the GET request must be rendered: " + rendered[0]);
        // A query parameter with no example is still present as an empty placeholder so the
        // operator can fill it in.
        assertTrue(rendered[0].contains("limit"), "the limit parameter must appear: " + rendered[0]);
    }

    @Test
    void stopOnAnIdlePanelLeavesTheButtonsUsable() throws Exception {
        boolean[] states = new boolean[4];
        onEdt(() -> {
            ApiTestingPanel p = new ApiTestingPanel();
            // Stopping when nothing is running must not throw or leave the panel wedged.
            p.stopButton.doClick();
            states[0] = p.stopButton.isEnabled();
            states[1] = p.sendButton.isEnabled();
            states[2] = p.fuzzAll.isEnabled();
            states[3] = p.scanAll.isEnabled();
            return null;
        });
        assertFalse(states[0], "Stop must return to disabled");
        assertTrue(states[1] && states[2] && states[3],
                "the action buttons must be usable after a stop with nothing running");
    }
}
