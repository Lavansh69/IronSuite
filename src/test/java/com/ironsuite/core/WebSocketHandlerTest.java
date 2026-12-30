package com.ironsuite.core;

import com.ironsuite.core.WebSocketHandler.Direction;
import com.ironsuite.core.WebSocketHandler.Opcode;
import com.ironsuite.core.WebSocketHandler.WebSocketConnection;
import com.ironsuite.core.WebSocketHandler.WebSocketFrame;
import com.ironsuite.core.WebSocketHandler.WebSocketListener;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.*;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The handler is written to by Netty I/O threads and read by the Swing EDT, while proxying a
 * session that can stream hundreds of frames per second. These tests pin down the guarantees that
 * arrangement depends on: unique frame ids, bounded history, snapshot iteration, and that one
 * throwing listener cannot starve the others.
 */
class WebSocketHandlerTest {

    @Test
    void frameIdsAreUniqueUnderConcurrentWriters() throws Exception {
        WebSocketHandler handler = new WebSocketHandler();
        WebSocketConnection conn = handler.openConnection("wss://example.com/ws", "example.com");
        int writers = 8;
        int perWriter = 400;

        ExecutorService pool = Executors.newFixedThreadPool(writers);
        CountDownLatch done = new CountDownLatch(writers);
        try {
            for (int t = 0; t < writers; t++) {
                pool.submit(() -> {
                    for (int i = 0; i < perWriter; i++) {
                        handler.interceptFrame(conn.getId(), Direction.CLIENT_TO_SERVER,
                                Opcode.TEXT, ("m" + i).getBytes(), true, true);
                    }
                    done.countDown();
                });
            }
            assertTrue(done.await(20, TimeUnit.SECONDS));
        } finally {
            pool.shutdownNow();
        }

        // A non-atomic counter would collide; every id must be distinct and dense from 1.
        Set<Long> ids = new HashSet<>();
        for (WebSocketFrame f : handler.getHistory()) ids.add(f.getId());
        assertEquals(writers * perWriter, ids.size(), "frame ids must be unique");
        assertEquals(writers * perWriter, conn.getFrameCount());
    }

    @Test
    void historyAndConnectionFramesAreBoundedEvenUnderBurstTraffic() {
        WebSocketHandler handler = new WebSocketHandler();
        WebSocketConnection conn = handler.openConnection("wss://example.com/ws", "example.com");

        // Far more frames than both caps.
        for (int i = 0; i < 15_000; i++) {
            handler.interceptFrame(conn.getId(), Direction.SERVER_TO_CLIENT,
                    Opcode.TEXT, ("burst-" + i).getBytes(), true, false);
        }

        assertTrue(handler.getHistory().size() <= 10_000,
                "global history must be capped, was " + handler.getHistory().size());
        assertTrue(conn.getFrameCount() <= 5_000,
                "per-connection history must be capped, was " + conn.getFrameCount());

        // Oldest frames are the ones evicted; the newest must still be present.
        Optional<WebSocketFrame> newest = handler.getHistory().stream().reduce((a, b) -> b);
        assertTrue(newest.isPresent());
        assertEquals("burst-14999", newest.get().getPayloadAsText());
    }

    @Test
    void closedConnectionsAreRetiredBeforeLiveOnesWhenTheCapIsHit() {
        WebSocketHandler handler = new WebSocketHandler();
        // A burst of short-lived connections that each close immediately — the classic churn
        // pattern that would otherwise fill the map with dead entries.
        for (int i = 0; i < 600; i++) {
            WebSocketConnection c = handler.openConnection("wss://host" + i + "/ws", "host" + i);
            handler.closeConnection(c.getId());
        }

        // The retired connections must have been reclaimed, and a fresh live connection must be
        // tracked rather than evicted to make room for a dead one.
        WebSocketConnection live = handler.openConnection("wss://live.example/ws", "live.example");
        assertTrue(handler.getConnectionCount() <= 500,
                "the connection cap must hold, was " + handler.getConnectionCount());
        WebSocketConnection tracked = handler.getConnection(live.getId());
        assertNotNull(tracked, "a live connection must not be evicted in favour of a closed one");
        assertTrue(tracked.isActive());
    }

    @Test
    void snapshotsCanBeIteratedWhileFramesAreStillArriving() throws Exception {
        WebSocketHandler handler = new WebSocketHandler();
        WebSocketConnection conn = handler.openConnection("wss://example.com/ws", "example.com");

        ExecutorService pool = Executors.newSingleThreadExecutor();
        CountDownLatch finished = new CountDownLatch(1);
        try {
            pool.submit(() -> {
                for (int i = 0; i < 20_000; i++) {
                    handler.interceptFrame(conn.getId(), Direction.CLIENT_TO_SERVER,
                            Opcode.TEXT, ("x" + i).getBytes(), true, true);
                }
                finished.countDown();
            });

            // Iterate snapshots repeatedly while the writer thread is still appending. A live view
            // here would throw ConcurrentModificationException.
            assertDoesNotThrow(() -> {
                for (int i = 0; i < 200; i++) {
                    handler.getConnections().keySet().forEach(k ->
                            handler.getHistory().forEach(WebSocketFrame::getPayloadAsText));
                }
            });
        } finally {
            pool.shutdownNow();
        }
        assertTrue(finished.await(20, TimeUnit.SECONDS));
        assertFalse(handler.getHistory().isEmpty());
    }

    @Test
    void aThrowingListenerDoesNotStarveTheOthers() {
        WebSocketHandler handler = new WebSocketHandler();
        AtomicInteger survived = new AtomicInteger();
        CountDownLatch call = new CountDownLatch(1);
        handler.addListener(new WebSocketListener() {
            public void onConnectionOpened(WebSocketConnection c) { throw new IllegalStateException("boom"); }
            public void onFrameReceived(WebSocketConnection c, WebSocketFrame f) { survived.incrementAndGet(); }
            public void onConnectionClosed(WebSocketConnection c) { }
        });
        handler.addListener(new WebSocketListener() {
            public void onConnectionOpened(WebSocketConnection c) { call.countDown(); }
            public void onFrameReceived(WebSocketConnection c, WebSocketFrame f) { }
            public void onConnectionClosed(WebSocketConnection c) { }
        });

        WebSocketConnection conn = handler.openConnection("wss://example.com/ws", "example.com");
        assertEquals(1, handler.getConnectionCount(), "connection must still be registered");
        handler.interceptFrame(conn.getId(), Direction.CLIENT_TO_SERVER,
                Opcode.TEXT, "hello".getBytes(), true, true);

        assertTimeoutPreemptively(Duration.ofSeconds(5), () -> call.await());
        assertEquals(1, survived.get(), "the healthy listener must still receive frames");
    }

    @Test
    void capturedPayloadIsIsolatedFromTheCallerArray() {
        byte[] payload = "secret-token".getBytes();
        WebSocketFrame frame = new WebSocketFrame(1, Direction.CLIENT_TO_SERVER,
                Opcode.TEXT, payload, true, true, "conn");

        // Zeroing the caller's buffer after capture must not corrupt the stored frame.
        Arrays.fill(payload, (byte) 0);
        assertEquals("secret-token", frame.getPayloadAsText());

        // And mutating the returned array must not alter the stored evidence.
        Arrays.fill(frame.getPayload(), (byte) 0);
        assertEquals("secret-token", frame.getPayloadAsText());
    }

    @Test
    void closeFramesMarkTheConnectionInactive() {
        WebSocketHandler handler = new WebSocketHandler();
        WebSocketConnection conn = handler.openConnection("wss://example.com/ws", "example.com");
        assertTrue(conn.isActive());
        handler.interceptFrame(conn.getId(), Direction.SERVER_TO_CLIENT,
                Opcode.CLOSE, new byte[]{0x03, (byte) 0xE8}, true, false);
        assertFalse(conn.isActive());
        assertNotEquals(-1, conn.getEndTime());
    }

    @Test
    void replayedFramesGetFreshIdsButKeepThePayloadAndDirection() {
        WebSocketHandler handler = new WebSocketHandler();
        WebSocketConnection conn = handler.openConnection("wss://example.com/ws", "example.com");
        WebSocketFrame original = handler.interceptFrame(conn.getId(),
                Direction.CLIENT_TO_SERVER, Opcode.TEXT, "hello".getBytes(), true, true);
        WebSocketFrame replay = handler.replayFrame(original);

        assertNotEquals(original.getId(), replay.getId());
        assertEquals(original.getDirection(), replay.getDirection());
        assertEquals(original.getOpcode(), replay.getOpcode());
        assertEquals("hello", replay.getPayloadAsText());
        assertEquals(original.getConnectionId(), replay.getConnectionId());
    }

    @Test
    void unknownConnectionFramesAreDroppedRatherThanRegistered() {
        WebSocketHandler handler = new WebSocketHandler();
        assertNull(handler.interceptFrame("no-such-connection",
                Direction.CLIENT_TO_SERVER, Opcode.TEXT, "x".getBytes(), true, true));
        assertTrue(handler.getHistory().isEmpty());
    }

    @Test
    void clearHistoryResetsAllCounters() {
        WebSocketHandler handler = new WebSocketHandler();
        WebSocketConnection conn = handler.openConnection("wss://example.com/ws", "example.com");
        handler.interceptFrame(conn.getId(), Direction.CLIENT_TO_SERVER,
                Opcode.TEXT, "a".getBytes(), true, true);
        assertEquals(1, handler.getHistory().size());

        handler.clearHistory();
        assertTrue(handler.getHistory().isEmpty());
        assertEquals(0, handler.getConnectionCount());

        // Ids restart, so the counter was reset and not just the buffers.
        WebSocketConnection c2 = handler.openConnection("wss://example.com/ws", "example.com");
        WebSocketFrame f = handler.interceptFrame(c2.getId(), Direction.CLIENT_TO_SERVER,
                Opcode.TEXT, "b".getBytes(), true, true);
        assertEquals(1, f.getId());
    }
}
