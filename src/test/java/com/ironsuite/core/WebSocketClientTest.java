package com.ironsuite.core;

import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.*;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.codec.http.HttpObjectAggregator;
import io.netty.handler.codec.http.HttpServerCodec;
import io.netty.handler.codec.http.websocketx.*;
import io.netty.util.CharsetUtil;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * End-to-end tests for {@link WebSocketClient} against a real WebSocket server running in the same
 * JVM. The client's job is to exchange frames and mirror them through {@link WebSocketHandler}, so
 * these tests assert on captured frames rather than on the Netty channel object: if the client
 * stopped reporting frames, the UI would go blank while traffic still flowed.
 */
class WebSocketClientTest {

    private EchoServer server;
    private WebSocketHandler handler;
    private WebSocketClient client;

    @BeforeEach
    void startServer() throws Exception {
        server = new EchoServer();
        server.start();
        handler = new WebSocketHandler();
    }

    @AfterEach
    void stopEverything() {
        if (client != null) client.disconnect();
        if (server != null) server.stop();
    }

    @Test
    void aSentTextFrameIsMirroredIntoTheHandler() throws Exception {
        client = new WebSocketClient(handler);
        String id = client.connect(server.url());
        assertNotNull(id);

        client.sendText("hello server");

        // The outgoing frame is recorded as client-to-server, so the UI sees what we sent even
        // before the echo comes back.
        List<WebSocketHandler.WebSocketFrame> sent = framesTo(WebSocketHandler.Direction.CLIENT_TO_SERVER);
        assertEquals(1, sent.size());
        assertEquals("hello server", sent.get(0).getPayloadAsText());
        assertEquals(WebSocketHandler.Opcode.TEXT, sent.get(0).getOpcode());
    }

    @Test
    void anEchoedFrameIsCapturedAsServerToClient() throws Exception {
        client = new WebSocketClient(handler);
        client.connect(server.url());
        client.sendText("ping-back");

        // The server echoes, so the same payload must arrive in the other direction.
        List<WebSocketHandler.WebSocketFrame> received = framesTo(WebSocketHandler.Direction.SERVER_TO_CLIENT);
        assertFalse(received.isEmpty(), "the echo must be captured");
        assertEquals("ping-back", received.get(0).getPayloadAsText());
    }

    @Test
    void binaryFramesRoundTrip() throws Exception {
        client = new WebSocketClient(handler);
        client.connect(server.url());
        byte[] payload = new byte[]{0x00, 0x01, (byte) 0xFF, (byte) 0xFE, 'A'};
        client.sendBinary(payload);

        List<WebSocketHandler.WebSocketFrame> received = framesTo(WebSocketHandler.Direction.SERVER_TO_CLIENT);
        assertFalse(received.isEmpty(), "the binary echo must be captured");
        assertEquals(WebSocketHandler.Opcode.BINARY, received.get(0).getOpcode());
        assertArrayEquals(payload, received.get(0).getPayload());
    }

    @Test
    void aServerPingIsAnsweredAndCaptured() throws Exception {
        client = new WebSocketClient(handler);
        client.connect(server.url());
        server.sendPing();

        // A ping must be answered with a pong or the peer may close the connection; the capture is
        // how the operator verifies that it actually happened.
        List<WebSocketHandler.WebSocketFrame> pongs = framesTo(WebSocketHandler.Opcode.PONG);
        assertFalse(pongs.isEmpty(), "the client must answer a ping with a pong");
    }

    @Test
    void aBadUrlSchemeIsRejectedBeforeAnyConnectionIsAttempted() {
        client = new WebSocketClient(handler);
        assertThrows(IllegalArgumentException.class, () -> client.connect("http://localhost/ws"));
    }

    @Test
    void connectingToADeadPortFailsRatherThanHanging() {
        server.stop();
        client = new WebSocketClient(handler);
        long start = System.currentTimeMillis();
        RuntimeException thrown = assertThrows(RuntimeException.class,
                () -> client.connect("ws://127.0.0.1:1/ws"));
        assertTrue(System.currentTimeMillis() - start < TimeUnit.SECONDS.toMillis(20),
                "a failed connect must not hang near the handshake timeout");
        assertNotNull(thrown.getMessage());
    }

    @Test
    void aSecondConnectOnTheSameClientIsRefused() throws Exception {
        client = new WebSocketClient(handler);
        client.connect(server.url());
        assertThrows(IllegalStateException.class, () -> client.connect(server.url()));
    }

    @Test
    void disconnectMarksTheConnectionClosed() throws Exception {
        client = new WebSocketClient(handler);
        String id = client.connect(server.url());
        client.disconnect();

        assertFalse(client.isConnected());
        WebSocketHandler.WebSocketConnection conn = handler.getConnection(id);
        assertNotNull(conn, "the connection must remain in the history after closing");
        assertFalse(conn.isActive());
    }

    /** Frames in the global history travelling in the given direction, waiting briefly for I/O. */
    private List<WebSocketHandler.WebSocketFrame> framesTo(WebSocketHandler.Direction direction)
            throws InterruptedException {
        return waitFor(() -> {
            List<WebSocketHandler.WebSocketFrame> out = new ArrayList<>();
            for (WebSocketHandler.WebSocketFrame f : handler.getHistory()) {
                if (f.getDirection() == direction) out.add(f);
            }
            return out;
        });
    }

    private List<WebSocketHandler.WebSocketFrame> framesTo(WebSocketHandler.Opcode opcode)
            throws InterruptedException {
        return waitFor(() -> {
            List<WebSocketHandler.WebSocketFrame> out = new ArrayList<>();
            for (WebSocketHandler.WebSocketFrame f : handler.getHistory()) {
                if (f.getOpcode() == opcode) out.add(f);
            }
            return out;
        });
    }

    /**
     * Frames arrive on the Netty event loop, so the assertion must wait for them instead of
     * assuming synchronous delivery. Bounded so a missed frame fails the test rather than hanging it.
     */
    private List<WebSocketHandler.WebSocketFrame> waitFor(
            java.util.concurrent.Callable<List<WebSocketHandler.WebSocketFrame>> probe)
            throws InterruptedException {
        long deadline = System.currentTimeMillis() + 4000;
        List<WebSocketHandler.WebSocketFrame> snapshot;
        do {
            try {
                snapshot = probe.call();
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
            if (!snapshot.isEmpty()) return snapshot;
            Thread.sleep(50);
        } while (System.currentTimeMillis() < deadline);
        return List.of();
    }

    /** A trivial WebSocket server that echoes every text/binary frame and answers pings. */
    private static final class EchoServer {

        private final EventLoopGroup boss = new NioEventLoopGroup(1);
        private final EventLoopGroup workers = new NioEventLoopGroup(1);
        private volatile int port = -1;
        private volatile Channel serverChannel;
        private volatile ChannelHandlerContext serverSide;

        void start() throws Exception {
            ServerBootstrap bootstrap = new ServerBootstrap();
            bootstrap.group(boss, workers)
                    .channel(NioServerSocketChannel.class)
                    .childHandler(new ChannelInitializer<SocketChannel>() {
                        @Override
                        protected void initChannel(SocketChannel ch) {
                            ch.pipeline().addLast("http", new HttpServerCodec());
                            ch.pipeline().addLast("aggregator", new HttpObjectAggregator(65536));
                            ch.pipeline().addLast("ws", new WebSocketServerProtocolHandler("/ws"));
                            ch.pipeline().addLast("echo", new SimpleChannelInboundHandler<WebSocketFrame>() {
                                @Override
                                public void channelActive(ChannelHandlerContext ctx) {
                                    // Remembered as soon as the channel is live rather than only when a
                                    // frame arrives, so a test can ping a connection that has exchanged
                                    // nothing but the handshake.
                                    serverSide = ctx;
                                }

                                @Override
                                protected void channelRead0(ChannelHandlerContext ctx, WebSocketFrame frame) {
                                    serverSide = ctx;
                                    ByteBuf payload = frame.content();
                                    if (frame instanceof TextWebSocketFrame) {
                                        ctx.writeAndFlush(new TextWebSocketFrame(payload.retain()));
                                    } else if (frame instanceof BinaryWebSocketFrame) {
                                        ctx.writeAndFlush(new BinaryWebSocketFrame(payload.retain()));
                                    } else if (frame instanceof PingWebSocketFrame) {
                                        ctx.writeAndFlush(new PongWebSocketFrame(payload.retain()));
                                    }
                                }
                            });
                        }
                    });
            serverChannel = bootstrap.bind("127.0.0.1", 0).sync().channel();
            port = ((java.net.InetSocketAddress) serverChannel.localAddress()).getPort();
        }

        String url() {
            return "ws://127.0.0.1:" + port + "/ws";
        }

        void sendPing() {
            ChannelHandlerContext ctx = serverSide;
            if (ctx != null && ctx.channel().isActive()) {
                ctx.writeAndFlush(new PingWebSocketFrame(
                        Unpooled.copiedBuffer("heartbeat", CharsetUtil.UTF_8)));
            }
        }

        void stop() {
            if (serverChannel != null) serverChannel.close();
            boss.shutdownGracefully(0, 1, TimeUnit.SECONDS);
            workers.shutdownGracefully(0, 1, TimeUnit.SECONDS);
        }
    }
}
