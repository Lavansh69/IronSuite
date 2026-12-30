package com.ironsuite.core;

import io.netty.bootstrap.ServerBootstrap;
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
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.WebSocket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/** Local end-to-end coverage for the proxy's actual WebSocket upgrade and frame bridge. */
class ProxyWebSocketIntegrationTest {

    private final ProxyServer proxy = ProxyServer.getInstance();
    private EchoServer server;

    @AfterEach
    void tearDown() {
        proxy.stop();
        proxy.getWebSocketHandler().clearHistory();
        if (server != null) server.stop();
    }

    @Test
    void proxyForwardsAndCapturesBothDirectionsAndBinaryFrames() throws Exception {
        server = new EchoServer();
        server.start();
        WebSocketHandler capture = proxy.getWebSocketHandler();
        CountDownLatch opened = new CountDownLatch(1);
        CountDownLatch frames = new CountDownLatch(4);
        capture.addListener(new WebSocketHandler.WebSocketListener() {
            @Override public void onConnectionOpened(WebSocketHandler.WebSocketConnection c) { opened.countDown(); }
            @Override public void onFrameReceived(WebSocketHandler.WebSocketConnection c, WebSocketHandler.WebSocketFrame f) { frames.countDown(); }
            @Override public void onConnectionClosed(WebSocketHandler.WebSocketConnection c) { }
        });

        proxy.start(0);
        HttpClient client = HttpClient.newBuilder()
                .proxy(ProxySelector.of(new InetSocketAddress("127.0.0.1", proxy.getBoundPort())))
                .build();
        CountDownLatch clientEcho = new CountDownLatch(1);
        WebSocket socket = client.newWebSocketBuilder().buildAsync(
                URI.create(server.url()), new WebSocket.Listener() {
                    @Override public void onOpen(WebSocket webSocket) { webSocket.request(1); }
                    @Override public CompletionStage<?> onText(WebSocket webSocket, CharSequence data, boolean last) {
                        if ("hello through proxy".contentEquals(data)) clientEcho.countDown();
                        webSocket.request(1);
                        return CompletableFuture.completedFuture(null);
                    }
                }).get(10, TimeUnit.SECONDS);

        assertTrue(opened.await(5, TimeUnit.SECONDS), "proxy must report a successful handshake");
        socket.sendText("hello through proxy", true).get(5, TimeUnit.SECONDS);
        socket.sendBinary(ByteBuffer.wrap(new byte[]{0, 1, (byte) 0xFF}), true)
                .get(5, TimeUnit.SECONDS);
        assertTrue(clientEcho.await(5, TimeUnit.SECONDS), "client must receive the echoed text");
        assertTrue(frames.await(5, TimeUnit.SECONDS), "proxy must capture the forwarded frames");

        List<WebSocketHandler.WebSocketFrame> history = capture.getHistory();
        assertTrue(history.stream().anyMatch(f -> f.getDirection() == WebSocketHandler.Direction.CLIENT_TO_SERVER
                && f.getOpcode() == WebSocketHandler.Opcode.TEXT
                && "hello through proxy".equals(f.getPayloadAsText())));
        assertTrue(history.stream().anyMatch(f -> f.getDirection() == WebSocketHandler.Direction.SERVER_TO_CLIENT
                && f.getOpcode() == WebSocketHandler.Opcode.TEXT
                && "hello through proxy".equals(f.getPayloadAsText())));
        assertTrue(history.stream().anyMatch(f -> f.getOpcode() == WebSocketHandler.Opcode.BINARY
                && f.getPayloadLength() == 3));
        socket.sendClose(WebSocket.NORMAL_CLOSURE, "done").get(5, TimeUnit.SECONDS);
    }

    @Test
    void proxyRetiresWebSocketChannelsOnShutdown() throws Exception {
        server = new EchoServer();
        server.start();
        proxy.getWebSocketHandler().clearHistory();
        proxy.start(0);
        HttpClient client = HttpClient.newBuilder()
                .proxy(ProxySelector.of(new InetSocketAddress("127.0.0.1", proxy.getBoundPort())))
                .build();
        WebSocket socket = client.newWebSocketBuilder().buildAsync(URI.create(server.url()),
                new WebSocket.Listener() { @Override public void onOpen(WebSocket ws) { ws.request(1); } })
                .get(10, TimeUnit.SECONDS);
        assertFalse(proxy.getWebSocketHandler().getConnections().isEmpty());
        proxy.stop();
        assertTrue(proxy.getWebSocketHandler().getConnections().values().stream().noneMatch(WebSocketHandler.WebSocketConnection::isActive));
        socket.abort();
    }

    private static final class EchoServer {
        private final EventLoopGroup boss = new NioEventLoopGroup(1);
        private final EventLoopGroup workers = new NioEventLoopGroup(1);
        private volatile Channel channel;
        private volatile int port;

        void start() throws Exception {
            channel = new ServerBootstrap().group(boss, workers)
                    .channel(NioServerSocketChannel.class)
                    .childHandler(new ChannelInitializer<SocketChannel>() {
                        @Override protected void initChannel(SocketChannel ch) {
                            ch.pipeline().addLast(new HttpServerCodec());
                            ch.pipeline().addLast(new HttpObjectAggregator(65536));
                            ch.pipeline().addLast(new WebSocketServerProtocolHandler("/ws"));
                            ch.pipeline().addLast(new SimpleChannelInboundHandler<WebSocketFrame>() {
                                @Override protected void channelRead0(ChannelHandlerContext ctx, WebSocketFrame frame) {
                                    if (frame instanceof TextWebSocketFrame) {
                                        ctx.writeAndFlush(new TextWebSocketFrame(frame.content().retain()));
                                    } else if (frame instanceof BinaryWebSocketFrame) {
                                        ctx.writeAndFlush(new BinaryWebSocketFrame(frame.content().retain()));
                                    }
                                }
                            });
                        }
                    }).bind("127.0.0.1", 0).sync().channel();
            port = ((InetSocketAddress) channel.localAddress()).getPort();
        }

        String url() { return "ws://127.0.0.1:" + port + "/ws"; }

        void stop() {
            if (channel != null) channel.close().syncUninterruptibly();
            boss.shutdownGracefully(0, 1, TimeUnit.SECONDS).syncUninterruptibly();
            workers.shutdownGracefully(0, 1, TimeUnit.SECONDS).syncUninterruptibly();
        }
    }
}
