package com.ironsuite.core;

import io.netty.bootstrap.Bootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.*;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioSocketChannel;
import io.netty.handler.codec.http.*;
import io.netty.handler.codec.http.websocketx.*;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.util.CharsetUtil;
import io.netty.util.concurrent.Promise;

import java.net.URI;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * A minimal WebSocket client used for WebSocket transport testing: it opens a connection to a
 * {@code ws://} or {@code wss://} URL, exchanges text and binary frames, and mirrors every frame in
 * both directions through {@link WebSocketHandler}, where the UI observes them.
 * <p>
 * Sending is synchronous-ish and returns once the frame is queued; receiving happens on the Netty
 * event loop, so frame arrival is reported to listeners rather than being something a caller can
 * wait on. Every connection is cancellable — {@link #disconnect()} closes the channel and shuts the
 * event loop down, and a connect that does not complete within {@link #CONNECT_TIMEOUT_SECONDS} is
 * failed rather than left hanging.
 */
public class WebSocketClient {

    private static final Logger LOG = Logger.getLogger(WebSocketClient.class.getName());
    private static final int CONNECT_TIMEOUT_SECONDS = 10;

    private final WebSocketHandler handler;
    private final EventLoopGroup group = new NioEventLoopGroup(1, r -> {
        Thread t = new Thread(r, "WebSocketClient");
        t.setDaemon(true);
        return t;
    });

    private volatile Channel channel;
    private volatile WebSocketHandler.WebSocketConnection connection;
    private volatile URI uri;
    private final AtomicBoolean connected = new AtomicBoolean(false);

    public WebSocketClient(WebSocketHandler handler) {
        this.handler = handler;
    }

    public boolean isConnected() {
        return connected.get();
    }

    public String getConnectionUrl() {
        return uri != null ? uri.toString() : "";
    }

    /** The connection id the handler assigned, or an empty string while not connected. */
    public String getConnectionId() {
        return connection != null ? connection.getId() : "";
    }

    /**
     * Opens a connection to the given URL. Blocks until the handshake completes or fails, so a
     * caller on a background thread learns the outcome; never call this from the Swing EDT.
     *
     * @return the connection id, or null if the handshake failed
     */
    public String connect(String url) throws InterruptedException {
        if (connected.get()) {
            throw new IllegalStateException("already connected to " + getConnectionUrl());
        }
        uri = URI.create(url);
        String scheme = uri.getScheme();
        if (!"ws".equalsIgnoreCase(scheme) && !"wss".equalsIgnoreCase(scheme)) {
            throw new IllegalArgumentException("not a websocket url: " + url);
        }
        boolean tls = "wss".equalsIgnoreCase(scheme);
        int port = uri.getPort() > 0 ? uri.getPort() : (tls ? 443 : 80);

        // Allocated from the event loop group up front so the handler can report the outcome on a
        // promise that exists before the channel is ever active.
        Promise<Void> handshake = group.next().newPromise();

        // Register the connection before the handshake runs: the first server frame can arrive on
        // the event loop the moment the upgrade completes, and interceptFrame drops frames whose
        // connection is unknown. If the handshake then fails, closeQuietly retires it.
        connection = handler.openConnection(url, uri.getHost());

        WebSocketHandshakeHandler handshakeHandler = new WebSocketHandshakeHandler(
                WebSocketClientHandshakerFactory.newHandshaker(
                        uri, WebSocketVersion.V13, null, true,
                        new DefaultHttpHeaders(), CONNECT_TIMEOUT_SECONDS * 1000),
                handshake);

        Bootstrap bootstrap = new Bootstrap();
        bootstrap.group(group)
                .channel(NioSocketChannel.class)
                .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, CONNECT_TIMEOUT_SECONDS * 1000)
                .handler(new ChannelInitializer<SocketChannel>() {
                    @Override
                    protected void initChannel(SocketChannel ch) throws Exception {
                        ChannelPipeline pipeline = ch.pipeline();
                        if (tls) {
                            // WSS targets are remote sites the operator pointed the client at; the
                            // platform default verification applies because this is a testing tool
                            // that must behave like a real browser toward the target.
                            SslContext ssl = SslContextBuilder.forClient().build();
                            pipeline.addLast("ssl", ssl.newHandler(ch.alloc(), uri.getHost(), port));
                        }
                        pipeline.addLast("http", new HttpClientCodec());
                        pipeline.addLast("aggregator", new HttpObjectAggregator(8192));
                        pipeline.addLast("ws", handshakeHandler);
                        pipeline.addLast("frames", new WebSocketFrameHandler());
                    }
                });

        ChannelFuture connectFuture;
        try {
            connectFuture = bootstrap.connect(uri.getHost(), port).sync();
        } catch (InterruptedException e) {
            closeQuietly();
            // A caller that is shutting down must stay able to observe the interrupt.
            Thread.currentThread().interrupt();
            throw e;
        } catch (Exception e) {
            // Netty rethrows the underlying IOException straight out of sync(); wrap it so callers
            // have one failure type to handle regardless of whether the TCP connect or the upgrade
            // is what went wrong.
            closeQuietly();
            throw new RuntimeException("connect failed", e);
        }
        if (!connectFuture.isSuccess()) {
            closeQuietly();
            throw new RuntimeException("connect failed", connectFuture.cause());
        }
        channel = connectFuture.channel();

        // The handshake handler signals completion on its own promise; await it so the caller knows
        // whether the upgrade actually succeeded rather than only that the TCP connection opened.
        if (!handshake.await(CONNECT_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
            closeQuietly();
            throw new RuntimeException("websocket handshake timed out for " + url);
        }
        if (!handshake.isSuccess()) {
            closeQuietly();
            throw new RuntimeException("websocket handshake failed", handshake.cause());
        }

        connected.set(true);
        LOG.info("WebSocket connected: " + url + " (id " + connection.getId() + ")");
        return connection.getId();
    }

    /**
     * Sends a text frame. Returns false if the connection is no longer open.
     */
    public boolean sendText(String text) {
        return send(WebSocketHandler.Opcode.TEXT,
                Unpooled.copiedBuffer(text, CharsetUtil.UTF_8));
    }

    /** Sends a binary frame from raw bytes. */
    public boolean sendBinary(byte[] payload) {
        return send(WebSocketHandler.Opcode.BINARY, Unpooled.wrappedBuffer(payload));
    }

    private boolean send(WebSocketHandler.Opcode opcode, ByteBuf payload) {
        if (!connected.get() || channel == null || !channel.isActive()) {
            return false;
        }
        byte[] bytes = new byte[payload.readableBytes()];
        payload.getBytes(payload.readerIndex(), bytes);
        channel.writeAndFlush(nettyFrame(opcode, payload.retain()));
        // Record the outgoing frame in the handler so the UI sees what this client sent, not just
        // what the server echoes back.
        handler.interceptFrame(getConnectionId(),
                WebSocketHandler.Direction.CLIENT_TO_SERVER,
                opcode, bytes, true, true);
        return true;
    }

    private static WebSocketFrame nettyFrame(WebSocketHandler.Opcode opcode, ByteBuf payload) {
        return switch (opcode) {
            case TEXT -> new TextWebSocketFrame(payload);
            case BINARY -> new BinaryWebSocketFrame(payload);
            default -> new TextWebSocketFrame(payload);
        };
    }

    private static WebSocketHandler.Opcode opcodeOf(WebSocketFrame frame) {
        if (frame instanceof TextWebSocketFrame) return WebSocketHandler.Opcode.TEXT;
        if (frame instanceof BinaryWebSocketFrame) return WebSocketHandler.Opcode.BINARY;
        if (frame instanceof PingWebSocketFrame) return WebSocketHandler.Opcode.PING;
        if (frame instanceof PongWebSocketFrame) return WebSocketHandler.Opcode.PONG;
        if (frame instanceof CloseWebSocketFrame) return WebSocketHandler.Opcode.CLOSE;
        return WebSocketHandler.Opcode.CONTINUATION;
    }

    /**
     * Closes the connection and releases the event loop. Safe to call more than once.
     */
    public void disconnect() {
        if (!connected.compareAndSet(true, false)) {
            return;
        }
        try {
            if (channel != null && channel.isActive()) {
                channel.writeAndFlush(new CloseWebSocketFrame()).addListener(ChannelFutureListener.CLOSE);
            }
        } finally {
            closeQuietly();
        }
    }

    private void closeQuietly() {
        if (connection != null) {
            handler.closeConnection(connection.getId());
        }
        group.shutdownGracefully(0, 2, TimeUnit.SECONDS);
    }

    /** Drives the handshake and exposes its outcome to the calling thread. */
    private static final class WebSocketHandshakeHandler extends SimpleChannelInboundHandler<FullHttpResponse> {

        private final WebSocketClientHandshaker handshaker;
        private final Promise<Void> handshake;

        WebSocketHandshakeHandler(WebSocketClientHandshaker handshaker, Promise<Void> handshake) {
            this.handshaker = handshaker;
            this.handshake = handshake;
        }

        @Override
        public void channelActive(ChannelHandlerContext ctx) {
            handshaker.handshake(ctx.channel()).addListener(future -> {
                if (!future.isSuccess()) handshake.tryFailure(future.cause());
            });
        }

        @Override
        protected void channelRead0(ChannelHandlerContext ctx, FullHttpResponse msg) {
            if (!handshaker.isHandshakeComplete()) {
                try {
                    handshaker.finishHandshake(ctx.channel(), msg);
                    handshake.trySuccess(null);
                } catch (WebSocketHandshakeException e) {
                    handshake.tryFailure(e);
                }
                return;
            }
            // After the handshake the WebSocketFrameHandler owns inbound traffic.
            ctx.fireChannelRead(msg.retain());
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            handshake.tryFailure(cause);
            ctx.close();
        }
    }

    /** Records every inbound frame in the handler; the UI reads them from there. */
    private final class WebSocketFrameHandler extends SimpleChannelInboundHandler<WebSocketFrame> {

        @Override
        protected void channelRead0(ChannelHandlerContext ctx, WebSocketFrame frame) {
            ByteBuf payload = frame.content();
            byte[] bytes = new byte[payload.readableBytes()];
            payload.getBytes(payload.readerIndex(), bytes);

            if (frame instanceof PingWebSocketFrame) {
                // A ping must be answered or the peer may close the connection. Record the reply so
                // the capture shows that it actually happened rather than just that it was sent.
                ctx.writeAndFlush(new PongWebSocketFrame(payload.retain()));
                handler.interceptFrame(getConnectionId(),
                        WebSocketHandler.Direction.CLIENT_TO_SERVER,
                        WebSocketHandler.Opcode.PONG, bytes, true, true);
            } else if (frame instanceof CloseWebSocketFrame) {
                connected.set(false);
                ctx.close();
            }

            handler.interceptFrame(getConnectionId(),
                    WebSocketHandler.Direction.SERVER_TO_CLIENT,
                    opcodeOf(frame), bytes, frame.isFinalFragment(), false);
        }

        @Override
        public void channelInactive(ChannelHandlerContext ctx) {
            connected.set(false);
            if (connection != null) {
                handler.closeConnection(connection.getId());
            }
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            LOG.log(Level.WARNING, "WebSocket error on " + getConnectionUrl(), cause);
            connected.set(false);
            ctx.close();
        }
    }
}
