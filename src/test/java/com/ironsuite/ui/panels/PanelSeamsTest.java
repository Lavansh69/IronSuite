package com.ironsuite.ui.panels;

import com.ironsuite.core.HttpRequestResponse;
import com.ironsuite.core.IntruderEngine.AttackType;
import com.ironsuite.core.graphql.GraphQLAnalyzer.GraphQLArg;
import com.ironsuite.core.graphql.GraphQLAnalyzer.GraphQLField;
import com.ironsuite.core.graphql.GraphQLAnalyzer.GraphQLSchema;
import com.ironsuite.core.graphql.GraphQLAnalyzer.GraphQLType;
import org.junit.jupiter.api.Test;

import javax.swing.tree.DefaultMutableTreeNode;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for the pure, dialog-free seams the five newly-wired panels expose so their parsing
 * and classification logic can be verified without constructing Swing or touching the network.
 */
class PanelSeamsTest {

    // ── RawRequest (Sequencer + Race) ────────────────────────────────

    @Test
    void rawRequestParsesHostAndDefaultsToPort80Http() {
        HttpRequestResponse r = RawRequest.parse("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", false);
        assertEquals("example.com", r.getHost());
        assertEquals(80, r.getPort());
        assertTrue(r.getUrl().startsWith("http://"), r.getUrl());
    }

    @Test
    void rawRequestHttpsForcesPort443AndHttpsScheme() {
        HttpRequestResponse r = RawRequest.parse("GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n", true);
        assertEquals(443, r.getPort());
        assertTrue(r.getUrl().startsWith("https://"), r.getUrl());
    }

    @Test
    void rawRequestRejectsBlankAndHostlessRequests() {
        assertThrows(IllegalArgumentException.class, () -> RawRequest.parse("   ", false));
        assertThrows(IllegalArgumentException.class,
                () -> RawRequest.parse("GET / HTTP/1.1\r\n\r\n", false));
    }

    // ── IntruderPanel.parseMarkers / attackTypeFor / joinPayloads ────

    @Test
    void parseMarkersExtractsPositionsAndStripsMarkers() {
        IntruderPanel.Markers m = IntruderPanel.parseMarkers("GET /a?x=§1§&y=§22§ Z");
        assertEquals("GET /a?x=1&y=22 Z", m.template());
        assertFalse(m.template().contains("§"));
        assertEquals(2, m.positions().size());
        int[] p0 = m.positions().get(0);
        int[] p1 = m.positions().get(1);
        assertEquals("1", m.template().substring(p0[0], p0[1]));
        assertEquals("22", m.template().substring(p1[0], p1[1]));
    }

    @Test
    void parseMarkersWithNoMarkersYieldsNoPositions() {
        IntruderPanel.Markers m = IntruderPanel.parseMarkers("GET / HTTP/1.1");
        assertTrue(m.positions().isEmpty());
        assertEquals("GET / HTTP/1.1", m.template());
    }

    @Test
    void parseMarkersDropsUnbalancedTrailingMarker() {
        IntruderPanel.Markers m = IntruderPanel.parseMarkers("a§b");
        assertEquals("ab", m.template());
        assertTrue(m.positions().isEmpty());
    }

    @Test
    void attackTypeForMapsLabelsAndDefaultsToSniper() {
        assertEquals(AttackType.SNIPER, IntruderPanel.attackTypeFor("Sniper"));
        assertEquals(AttackType.BATTERING_RAM, IntruderPanel.attackTypeFor("Battering Ram"));
        assertEquals(AttackType.PITCHFORK, IntruderPanel.attackTypeFor("Pitchfork"));
        assertEquals(AttackType.CLUSTER_BOMB, IntruderPanel.attackTypeFor("Cluster Bomb"));
        assertEquals(AttackType.SNIPER, IntruderPanel.attackTypeFor(null));
        assertEquals(AttackType.SNIPER, IntruderPanel.attackTypeFor("???"));
    }

    @Test
    void joinPayloadsSkipsNullSniperGaps() {
        assertEquals("admin", IntruderPanel.joinPayloads(new String[]{null, "admin"}));
        assertEquals("a, b", IntruderPanel.joinPayloads(new String[]{"a", "b"}));
        assertEquals("", IntruderPanel.joinPayloads(null));
        assertEquals("", IntruderPanel.joinPayloads(new String[]{null, null}));
    }

    // ── GraphQLPanel seams ───────────────────────────────────────────

    private static GraphQLSchema sampleSchema() {
        GraphQLType query = new GraphQLType("Query", "OBJECT", List.of(
                new GraphQLField("user", "User", false, List.of(new GraphQLArg("id", "ID"))),
                new GraphQLField("posts", "Post", false, List.of())));
        GraphQLType user = new GraphQLType("User", "OBJECT", List.of(
                new GraphQLField("name", "String", false, List.of())));
        return new GraphQLSchema(List.of(query, user), List.of("user", "posts"), List.of());
    }

    @Test
    void rootTypeNameFindsTheTypeWhoseFieldsMatch() {
        assertEquals("Query", GraphQLPanel.rootTypeName(sampleSchema(), List.of("user", "posts")));
        assertNull(GraphQLPanel.rootTypeName(sampleSchema(), List.of()));
    }

    @Test
    void rootFieldTargetsPairsEachRootFieldWithItsType() {
        List<String[]> targets = GraphQLPanel.rootFieldTargets(sampleSchema());
        assertEquals(2, targets.size());
        assertArrayEquals(new String[]{"Query", "user"}, targets.get(0));
        assertArrayEquals(new String[]{"Query", "posts"}, targets.get(1));
    }

    @Test
    void buildSchemaTreeHasQueryMutationAndTypesBranches() {
        DefaultMutableTreeNode root = GraphQLPanel.buildSchemaTree(sampleSchema());
        assertEquals(3, root.getChildCount());
        assertEquals("Query (2)", ((DefaultMutableTreeNode) root.getChildAt(0)).getUserObject());
        assertEquals(2, root.getChildAt(0).getChildCount());
    }

    @Test
    void classifySortsResponsesIntoSeverities() {
        assertEquals("Info", GraphQLPanel.classify("f", "error: boom")[1]);
        assertEquals("Medium", GraphQLPanel.classify("f", "{\"data\":\"<script>alert(1)</script>\"}")[1]);
        assertEquals("Low", GraphQLPanel.classify("f", "{\"data\":{\"x\":1}}")[1]);
        assertEquals("Info", GraphQLPanel.classify("f", "{\"errors\":[{\"message\":\"bad\"}]}")[1]);
    }

    // ── ScannerPanel.targetForUrl ────────────────────────────────────

    @Test
    void targetForUrlDefaultsSchemeAndPort() {
        HttpRequestResponse r = ScannerPanel.targetForUrl("example.com");
        assertEquals("example.com", r.getHost());
        assertEquals(80, r.getPort());
        assertEquals("GET", r.getMethod());
        assertEquals("/", r.getPath());
    }

    @Test
    void targetForUrlKeepsExplicitPortAndPath() {
        HttpRequestResponse r = ScannerPanel.targetForUrl("https://example.com:8443/api?x=1");
        assertEquals("example.com", r.getHost());
        assertEquals(8443, r.getPort());
        assertEquals("/api?x=1", r.getPath());
    }

    @Test
    void targetForUrlRejectsUrlWithoutHost() {
        assertThrows(RuntimeException.class, () -> ScannerPanel.targetForUrl("http://"));
    }
}
