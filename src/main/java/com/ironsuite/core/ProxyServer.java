package com.ironsuite.core;

import io.netty.bootstrap.Bootstrap;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.*;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.channel.socket.nio.NioSocketChannel;
import io.netty.handler.codec.http.*;
import io.netty.handler.codec.http.websocketx.WebSocket13FrameDecoder;
import io.netty.handler.codec.http.websocketx.WebSocket13FrameEncoder;
import io.netty.handler.codec.http.websocketx.WebSocketFrame;
import io.netty.handler.codec.ByteToMessageDecoder;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.SslHandler;
import io.netty.handler.ssl.util.InsecureTrustManagerFactory;
import io.netty.handler.timeout.IdleStateEvent;
import io.netty.handler.timeout.IdleStateHandler;
import io.netty.handler.timeout.ReadTimeoutException;
import io.netty.handler.timeout.ReadTimeoutHandler;
import io.netty.util.ReferenceCountUtil;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * High-performance HTTP/HTTPS intercepting proxy server built on Netty.
 * Supports CONNECT tunneling for HTTPS with dynamic certificate generation,
 * request/response interception, and listener-based event notification.
 */
public final class ProxyServer {

    private static final Logger LOG = Logger.getLogger(ProxyServer.class.getName());
    private static volatile ProxyServer instance;

    private EventLoopGroup bossGroup;
    private EventLoopGroup workerGroup;
    private Channel serverChannel;
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean interceptEnabled = new AtomicBoolean(false);
    private final CopyOnWriteArrayList<ProxyListener> listeners = new CopyOnWriteArrayList<>();
    private volatile int port;

    /**
     * Optional handler invoked (off the Netty event loop) with every completed
     * request/response pair so that passive checks can run over proxied traffic.
     * Registered by the UI layer to feed {@link ScannerEngine#scanPassive}.
     */
    private volatile Consumer<HttpRequestResponse> passiveScanHandler;

    /**
     * Bounded executor for passive-scan work. Passive scanning is best-effort: under
     * sustained high traffic a full queue means a pair is skipped rather than growing
     * the queue without limit. Recreated on each {@link #start(int)} so a stop/start
     * cycle yields a live pool.
     */
    private volatile ExecutorService passiveScanPool = createPassiveScanPool();

    /** Off-event-loop executor for expensive server-cert generation (RSA keygen). */
    private volatile ExecutorService sslGenExecutor = createSslGenExecutor();
    private final WebSocketHandler webSocketHandler = new WebSocketHandler();
    private final Set<Channel> webSocketChannels = ConcurrentHashMap.newKeySet();
    private static final int MAX_WEBSOCKET_FRAME_SIZE = 16 * 1024 * 1024;

    /**
     * Listener interface for proxy events.
     * Implementations can inspect and modify requests and responses in transit.
     */
    public interface ProxyListener {
        /**
         * Called when a request is received from the client.
         *
         * @param request the intercepted request
         * @return the (potentially modified) request to forward, or null to drop it
         */
        HttpRequestResponse onRequest(HttpRequestResponse request);

        /**
         * Called when a response is received from the target server.
         *
         * @param response the intercepted response (same object, now with response fields populated)
         * @return the (potentially modified) response to send back to client, or null to drop it
         */
        HttpRequestResponse onResponse(HttpRequestResponse response);
    }

    private ProxyServer() {}

    private static ExecutorService createPassiveScanPool() {
        return new ThreadPoolExecutor(
                2, 2, 30L, TimeUnit.SECONDS,
                new LinkedBlockingQueue<>(2000),
                r -> { Thread t = new Thread(r, "PassiveScan"); t.setDaemon(true); return t; },
                (r, exec) -> LOG.fine("Passive-scan queue saturated; skipping a pending pair"));
    }

    private static ExecutorService createSslGenExecutor() {
        return Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "IronSuite-SSLGen");
            t.setDaemon(true);
            return t;
        });
    }

    /**
     * Get the singleton ProxyServer instance.
     */
    public static ProxyServer getInstance() {
        if (instance == null) {
            synchronized (ProxyServer.class) {
                if (instance == null) {
                    instance = new ProxyServer();
                }
            }
        }
        return instance;
    }

    /** Shared live capture surface used by the proxy and the WebSocket UI. */
    public WebSocketHandler getWebSocketHandler() {
        return webSocketHandler;
    }

    /**
     * Start the proxy server on the specified port.
     *
     * @param port the TCP port to listen on
     */
    public void start(int port) {
        if (running.get()) {
            LOG.warning("Proxy is already running on port " + this.port);
            return;
        }

        this.port = port;
        this.bossGroup = new NioEventLoopGroup(1);
        this.workerGroup = new NioEventLoopGroup();

        try {
            ServerBootstrap bootstrap = new ServerBootstrap();
            bootstrap.group(bossGroup, workerGroup)
                    .channel(NioServerSocketChannel.class)
                    .childHandler(new ChannelInitializer<SocketChannel>() {
                        @Override
                        protected void initChannel(SocketChannel ch) {
                            ch.pipeline().addLast(
                                    new IdleStateHandler(0, 0, 300, TimeUnit.SECONDS),
                                    new HttpServerCodec(),
                                    new HttpObjectAggregator(10 * 1024 * 1024),
                                    new ProxyFrontendHandler()
                            );
                        }
                    })
                    .option(ChannelOption.SO_BACKLOG, 256)
                    .childOption(ChannelOption.SO_KEEPALIVE, true)
                    .childOption(ChannelOption.AUTO_READ, true);

            ChannelFuture future = bootstrap.bind("127.0.0.1", port).sync();
            this.serverChannel = future.channel();
            this.port = ((InetSocketAddress) serverChannel.localAddress()).getPort();
            running.set(true);
            LOG.info("IronSuite Proxy started on port " + port);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            shutdown();
            throw new RuntimeException("Proxy start interrupted", e);
        } catch (Exception e) {
            shutdown();
            throw new RuntimeException("Failed to start proxy on port " + port, e);
        }
    }

    /**
     * Stop the proxy server and release all resources.
     */
    public void stop() {
        if (!running.get()) return;
        LOG.info("Stopping IronSuite Proxy...");
        shutdown();
        LOG.info("IronSuite Proxy stopped");
    }

    private void shutdown() {
        running.set(false);
        for (Channel channel : webSocketChannels) {
            channel.close();
        }
        webSocketChannels.clear();
        webSocketHandler.closeAllConnections();
        if (serverChannel != null) {
            serverChannel.close().syncUninterruptibly();
            serverChannel = null;
        }
        if (bossGroup != null) {
            bossGroup.shutdownGracefully();
            bossGroup = null;
        }
        if (workerGroup != null) {
            workerGroup.shutdownGracefully();
            workerGroup = null;
        }
        // Stop accepting passive-scan work and let in-flight checks finish.
        passiveScanPool.shutdown();
        try {
            if (!passiveScanPool.awaitTermination(5, TimeUnit.SECONDS)) {
                passiveScanPool.shutdownNow();
            }
        } catch (InterruptedException e) {
            passiveScanPool.shutdownNow();
            Thread.currentThread().interrupt();
        }
        passiveScanPool = createPassiveScanPool();
        if (sslGenExecutor != null) {
            sslGenExecutor.shutdownNow();
            sslGenExecutor = createSslGenExecutor();
        }
    }

    /**
     * Check if the proxy is currently running.
     */
    public boolean isRunning() {
        return running.get();
    }

    /**
     * Enable or disable request/response interception.
     * When enabled, listeners are called for each request and response.
     */
    public void setInterceptEnabled(boolean enabled) {
        interceptEnabled.set(enabled);
        LOG.info("Proxy interception " + (enabled ? "enabled" : "disabled"));
    }

    /**
     * Check if interception is enabled.
     */
    public boolean isInterceptEnabled() {
        return interceptEnabled.get();
    }

    /**
     * Register a handler invoked with each completed request/response pair so that
     * passive scanning can observe proxied traffic. The handler runs on a bounded
     * background executor — never on the Netty event loop — so a slow or blocking
     * handler cannot stall the proxy. Pass {@code null} to disable.
     */
    public void setPassiveScanHandler(Consumer<HttpRequestResponse> handler) {
        this.passiveScanHandler = handler;
    }

    /**
     * Registers a proxy event listener.
     */
    public void addListener(ProxyListener listener) {
        if (listener != null) listeners.add(listener);
    }

    /**
     * Remove a proxy event listener.
     */
    public void removeListener(ProxyListener listener) {
        listeners.remove(listener);
    }

    public int getPort() {
        return port;
    }

    /**
     * The port the proxy is actually bound to. Differs from {@link #getPort()} when the proxy was
     * started on port 0 (OS-assigned), which is how the tests pick a free port.
     */
    public int getBoundPort() {
        if (serverChannel == null) return -1;
        try {
            return ((InetSocketAddress) serverChannel.localAddress()).getPort();
        } catch (Exception e) {
            return -1;
        }
    }

    // ========== Proxy Frontend Handler ==========

    /**
     * Handles incoming client connections. Routes CONNECT requests for HTTPS tunneling
     * and forwards plain HTTP requests to the target server.
     */
    private class ProxyFrontendHandler extends ChannelInboundHandlerAdapter {

        private String connectHost;
        private int connectPort;
        private boolean tunnelMode = false;

        @Override
        public void channelRead(ChannelHandlerContext ctx, Object msg) {
            if (msg instanceof FullHttpRequest request) {
                try {
                    if (request.method() == HttpMethod.CONNECT) {
                        handleConnect(ctx, request);
                    } else {
                        handleHttpRequest(ctx, request);
                    }
                } finally {
                    ReferenceCountUtil.release(msg);
                }
            } else {
                ReferenceCountUtil.release(msg);
            }
        }

        /**
         * Handle CONNECT method for HTTPS tunneling.
         * Sends 200 Connection Established, then upgrades the pipeline to handle SSL.
         */
        private void handleConnect(ChannelHandlerContext ctx, FullHttpRequest request) {
            String hostPort = request.uri();
            String[] parts = hostPort.split(":", 2);
            this.connectHost = parts[0];
            if (parts.length > 1) {
                try { this.connectPort = Integer.parseInt(parts[1]); }
                catch (NumberFormatException e) { this.connectPort = 443; }
            } else {
                this.connectPort = 443;
            }
            this.tunnelMode = true;
            ctx.channel().config().setAutoRead(false);

            // Send 200 Connection Established
            DefaultFullHttpResponse response = new DefaultFullHttpResponse(
                    HttpVersion.HTTP_1_1, new HttpResponseStatus(200, "Connection Established"));
            ctx.writeAndFlush(response).addListener(future -> {
                if (future.isSuccess()) {
                    // Some clients use CONNECT for ws:// as well as https://. Remove the HTTP
                    // request decoder before looking at the first tunnel byte, otherwise the
                    // sniffer would consume the CONNECT request itself instead of the tunneled
                    // protocol.
                    ChannelPipeline pipeline = ctx.pipeline();
                    try { pipeline.remove(HttpObjectAggregator.class); } catch (Exception ignored) { }
                    try { pipeline.remove(HttpServerCodec.class); } catch (Exception ignored) { }
                    try { pipeline.remove(this); } catch (Exception ignored) { }
                    pipeline.addLast("connectSniffer", new ConnectProtocolSniffer(this, connectHost, connectPort));
                    ctx.channel().config().setAutoRead(true);
                } else {
                    ctx.close();
                }
            });
        }

        /**
         * Upgrade the pipeline after CONNECT: remove HTTP codec, add SSL handler
         * (using a dynamically generated cert), then re-add HTTP codec.
         */
        private void upgradePipelineForSSL(ChannelHandlerContext ctx) {
            upgradePipelineForSSL(ctx, null);
        }

        private void upgradePipelineForSSL(ChannelHandlerContext ctx, ByteBuf pending) {
            ChannelPipeline pipeline = ctx.pipeline();

            // Disable auto-read while regenerating SSL pipeline off the event loop
            // so inbound TLS bytes from client aren't read and dropped before SslHandler is added.
            ctx.channel().config().setAutoRead(false);

            // Remove existing HTTP handlers
            try { pipeline.remove(HttpServerCodec.class); } catch (Exception ignored) {}
            try { pipeline.remove(HttpObjectAggregator.class); } catch (Exception ignored) {}
            try { pipeline.remove(this); } catch (Exception ignored) {}

            // RSA keygen is expensive (50-300ms); run off the event loop.
            final String host = connectHost;
            final int port = connectPort;
            sslGenExecutor.execute(() -> {
                try {
                    SSLContext sslCtx = SSLContextManager.getInstance().createServerSSLContext(host);
                    SSLEngine engine = sslCtx.createSSLEngine();
                    engine.setUseClientMode(false);
                    // Pipeline modifications must happen on the event loop.
                    ctx.channel().eventLoop().execute(() -> {
                        try {
                            try {
                                if (pipeline.get(IdleStateHandler.class) != null) {
                                    pipeline.replace(IdleStateHandler.class, "idle",
                                            new IdleStateHandler(0, 0, 600, TimeUnit.SECONDS));
                                }
                            } catch (Exception ignored) {}
                            pipeline.addLast("ssl", new SslHandler(engine));
                            pipeline.addLast("httpCodec", new HttpServerCodec());
                            pipeline.addLast("aggregator", new HttpObjectAggregator(10 * 1024 * 1024));
                            pipeline.addLast("handler", new ProxyTunnelHandler(host, port, true));
                            ctx.channel().config().setAutoRead(true);
                            if (pending != null && pending.isReadable()) {
                                pipeline.fireChannelRead(pending);
                                pipeline.fireChannelReadComplete();
                            } else if (pending != null) {
                                pending.release();
                            }
                        } catch (Exception e) {
                            if (pending != null) pending.release();
                            LOG.log(Level.SEVERE, "Failed to setup SSL tunnel for " + host, e);
                            ctx.close();
                        }
                    });
                } catch (Exception e) {
                    LOG.log(Level.SEVERE, "Failed to generate SSL context for " + host, e);
                    ctx.channel().eventLoop().execute(ctx::close);
                }
            });
        }

        /**
         * Handle a plain HTTP request (non-CONNECT).
         * Parse the request, notify listeners, forward to target, relay response.
         */
        private void handleHttpRequest(ChannelHandlerContext ctx, FullHttpRequest nettyRequest) {
            Instant startTime = Instant.now();

            if (isWebSocketUpgrade(nettyRequest)) {
                String host = hostFromRequest(nettyRequest);
                int targetPort = portFromRequest(nettyRequest, 80);
                if (host == null || host.isBlank()) {
                    sendErrorResponse(ctx, HttpResponseStatus.BAD_GATEWAY, "Cannot determine WebSocket host");
                } else {
                    handleWebSocketUpgrade(ctx, nettyRequest, host, targetPort, false);
                }
                return;
            }

            // Build HttpRequestResponse from Netty request
            HttpRequestResponse hrr = nettyRequestToHRR(nettyRequest, false, null, 80);

            // Notify listeners
            HttpRequestResponse finalRequest = notifyRequestListeners(hrr);
            if (finalRequest == null) {
                sendErrorResponse(ctx, HttpResponseStatus.FORBIDDEN, "Request blocked by IronSuite");
                return;
            }

            // Determine target host/port from the request
            String targetHost = finalRequest.getHost();
            int targetPort = finalRequest.getPort();
            if (targetHost == null || targetHost.isEmpty()) {
                sendErrorResponse(ctx, HttpResponseStatus.BAD_GATEWAY, "Cannot determine target host");
                return;
            }

            // Forward request to target server
            forwardRequest(ctx, finalRequest, targetHost, targetPort, false, startTime);
        }

        @Override
        public void userEventTriggered(ChannelHandlerContext ctx, Object evt) throws Exception {
            if (evt instanceof IdleStateEvent) {
                ctx.close();
            } else {
                super.userEventTriggered(ctx, evt);
            }
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            LOG.log(Level.FINE, "Proxy frontend error", cause);
            ctx.close();
        }
    }

    // ========== Tunnel Handler (for HTTPS after CONNECT) ==========

    /**
     * Handles decrypted HTTP traffic inside an established HTTPS tunnel.
     */
    private class ProxyTunnelHandler extends ChannelInboundHandlerAdapter {

        private final String targetHost;
        private final int targetPort;
        private final boolean upstreamSsl;

        ProxyTunnelHandler(String targetHost, int targetPort, boolean upstreamSsl) {
            this.targetHost = targetHost;
            this.targetPort = targetPort;
            this.upstreamSsl = upstreamSsl;
        }

        @Override
        public void channelRead(ChannelHandlerContext ctx, Object msg) {
            if (msg instanceof FullHttpRequest request) {
                try {
                    handleTunnelRequest(ctx, request);
                } finally {
                    ReferenceCountUtil.release(msg);
                }
            } else {
                ReferenceCountUtil.release(msg);
            }
        }

        private void handleTunnelRequest(ChannelHandlerContext ctx, FullHttpRequest nettyRequest) {
            Instant startTime = Instant.now();

            if (isWebSocketUpgrade(nettyRequest)) {
                handleWebSocketUpgrade(ctx, nettyRequest, targetHost, targetPort, upstreamSsl);
                return;
            }

            HttpRequestResponse hrr = nettyRequestToHRR(nettyRequest, true, targetHost, targetPort);

            HttpRequestResponse finalRequest = notifyRequestListeners(hrr);
            if (finalRequest == null) {
                sendErrorResponse(ctx, HttpResponseStatus.FORBIDDEN, "Request blocked by IronSuite");
                return;
            }

            forwardRequest(ctx, finalRequest, targetHost, targetPort, true, startTime);
        }

        @Override
        public void userEventTriggered(ChannelHandlerContext ctx, Object evt) throws Exception {
            if (evt instanceof IdleStateEvent) {
                ctx.close();
            } else {
                super.userEventTriggered(ctx, evt);
            }
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            LOG.log(Level.FINE, "Proxy tunnel error for " + targetHost, cause);
            ctx.close();
        }
    }

    /** Chooses TLS or plaintext for a CONNECT tunnel without consuming the first protocol bytes. */
    private final class ConnectProtocolSniffer extends ByteToMessageDecoder {
        private final ProxyFrontendHandler owner;
        private final String host;
        private final int port;

        private ConnectProtocolSniffer(ProxyFrontendHandler owner, String host, int port) {
            this.owner = owner;
            this.host = host;
            this.port = port;
        }

        @Override
        protected void decode(ChannelHandlerContext ctx, ByteBuf in, List<Object> out) {
            if (!in.isReadable()) return;
            int first = in.getUnsignedByte(in.readerIndex());
            boolean tls = first == 0x14 || first == 0x15 || first == 0x16 || first == 0x17;
            ByteBuf pending = in.readRetainedSlice(in.readableBytes());
            ctx.pipeline().remove(this);
            if (tls) {
                owner.upgradePipelineForSSL(ctx, pending);
            } else {
                try {
                    ctx.pipeline().addLast("httpCodec", new HttpServerCodec());
                    ctx.pipeline().addLast("aggregator", new HttpObjectAggregator(10 * 1024 * 1024));
                    ctx.pipeline().addLast("handler", new ProxyTunnelHandler(host, port, false));
                    ctx.pipeline().fireChannelRead(pending);
                    ctx.pipeline().fireChannelReadComplete();
                } catch (Exception e) {
                    pending.release();
                    ctx.close();
                }
            }
        }
    }

    // ========== WebSocket proxying =========================================

    private static boolean isWebSocketUpgrade(FullHttpRequest request) {
        String upgrade = request.headers().get(HttpHeaderNames.UPGRADE);
        String connection = request.headers().get(HttpHeaderNames.CONNECTION);
        return upgrade != null && "websocket".equalsIgnoreCase(upgrade)
                && connection != null && connection.toLowerCase(Locale.ROOT).contains("upgrade")
                && HttpUtil.isKeepAlive(request);
    }

    private static String hostFromRequest(FullHttpRequest request) {
        String hostHeader = request.headers().get(HttpHeaderNames.HOST);
        if (hostHeader != null && !hostHeader.isBlank()) {
            int colon = hostHeader.lastIndexOf(':');
            if (colon > 0 && hostHeader.indexOf(':') == colon) return hostHeader.substring(0, colon);
            return hostHeader;
        }
        try {
            return java.net.URI.create(request.uri()).getHost();
        } catch (Exception ignored) {
            return null;
        }
    }

    private static int portFromRequest(FullHttpRequest request, int defaultPort) {
        String hostHeader = request.headers().get(HttpHeaderNames.HOST);
        if (hostHeader != null) {
            int colon = hostHeader.lastIndexOf(':');
            if (colon > 0 && hostHeader.indexOf(':') == colon) {
                try { return Integer.parseInt(hostHeader.substring(colon + 1)); }
                catch (NumberFormatException ignored) { }
            }
        }
        try {
            int port = java.net.URI.create(request.uri()).getPort();
            return port > 0 ? port : defaultPort;
        } catch (Exception ignored) {
            return defaultPort;
        }
    }

    private void handleWebSocketUpgrade(ChannelHandlerContext clientCtx, FullHttpRequest request,
                                        String targetHost, int targetPort, boolean useSSL) {
        final String path = websocketPath(request.uri());
        final DefaultFullHttpRequest upstreamRequest = new DefaultFullHttpRequest(
                HttpVersion.HTTP_1_1, HttpMethod.GET, path,
                Unpooled.copiedBuffer(request.content()));
        for (Map.Entry<String, String> entry : request.headers()) {
            // The proxy deliberately does not negotiate extensions because the frame bridge
            // forwards decoded frames unchanged and must not accidentally double-compress them.
            if (entry.getKey().equalsIgnoreCase("Proxy-Connection")
                    || entry.getKey().equalsIgnoreCase(HttpHeaderNames.SEC_WEBSOCKET_EXTENSIONS.toString())) {
                continue;
            }
            upstreamRequest.headers().add(entry.getKey(), entry.getValue());
        }
        String hostValue = targetHost + (targetPort == (useSSL ? 443 : 80) ? "" : ":" + targetPort);
        upstreamRequest.headers().set(HttpHeaderNames.HOST, hostValue);
        upstreamRequest.headers().set(HttpHeaderNames.CONNECTION, HttpHeaderValues.UPGRADE);
        upstreamRequest.headers().set(HttpHeaderNames.UPGRADE, HttpHeaderValues.WEBSOCKET);
        upstreamRequest.headers().set(HttpHeaderNames.CONTENT_LENGTH, upstreamRequest.content().readableBytes());

        Bootstrap bootstrap = new Bootstrap();
        bootstrap.group(clientCtx.channel().eventLoop())
                .channel(NioSocketChannel.class)
                .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, 10_000)
                .handler(new ChannelInitializer<SocketChannel>() {
                    @Override
                    protected void initChannel(SocketChannel ch) throws Exception {
                        ChannelPipeline pipeline = ch.pipeline();
                        if (useSSL) {
                            SslContextBuilder builder = SslContextBuilder.forClient();
                            if (SSLContextManager.getInstance().isAllowInsecureUpstreamTls()) {
                                builder.trustManager(InsecureTrustManagerFactory.INSTANCE);
                            }
                            SslHandler ssl = builder.build().newHandler(ch.alloc(), targetHost, targetPort);
                            if (!SSLContextManager.getInstance().isAllowInsecureUpstreamTls()) {
                                SSLParameters params = ssl.engine().getSSLParameters();
                                params.setEndpointIdentificationAlgorithm("HTTPS");
                                ssl.engine().setSSLParameters(params);
                            }
                            pipeline.addLast("ssl", ssl);
                        }
                        pipeline.addLast("wsReadTimeout", new ReadTimeoutHandler(30, TimeUnit.SECONDS));
                        pipeline.addLast("wsHttpCodec", new HttpClientCodec());
                        pipeline.addLast("wsAggregator", new HttpObjectAggregator(64 * 1024));
                        pipeline.addLast("wsHandshake", new WebSocketUpstreamHandshakeHandler(
                                clientCtx, upstreamRequest, targetHost, targetPort, useSSL));
                    }
                });

        bootstrap.connect(targetHost, targetPort).addListener((ChannelFutureListener) future -> {
            if (!future.isSuccess()) {
                LOG.log(Level.FINE, "WebSocket upstream connect failed to " + targetHost, future.cause());
                sendErrorResponse(clientCtx, HttpResponseStatus.BAD_GATEWAY,
                        "Failed to connect to WebSocket target");
            } else {
            }
        });
    }

    private static String websocketPath(String uri) {
        try {
            java.net.URI parsed = java.net.URI.create(uri);
            if (parsed.isAbsolute()) {
                String path = parsed.getRawPath();
                if (path == null || path.isEmpty()) path = "/";
                return parsed.getRawQuery() == null ? path : path + "?" + parsed.getRawQuery();
            }
        } catch (Exception ignored) { }
        return uri == null || uri.isEmpty() ? "/" : uri;
    }

    private void installWebSocketPipelines(Channel clientChannel, Channel upstreamChannel,
                                            WebSocketHandler.WebSocketConnection connection,
                                            ChannelHandlerContext upstreamHandshakeCtx) {
        WebSocketBridgeHandler clientBridge = new WebSocketBridgeHandler(
                connection, WebSocketHandler.Direction.CLIENT_TO_SERVER, upstreamChannel);
        WebSocketBridgeHandler upstreamBridge = new WebSocketBridgeHandler(
                connection, WebSocketHandler.Direction.SERVER_TO_CLIENT, clientChannel);

        clientChannel.eventLoop().execute(() -> {
            ChannelPipeline pipeline = clientChannel.pipeline();
            removeHttpHandlers(pipeline);
            pipeline.addLast("wsDecoder", new WebSocket13FrameDecoder(true, false, MAX_WEBSOCKET_FRAME_SIZE));
            pipeline.addLast("wsEncoder", new WebSocket13FrameEncoder(false));
            pipeline.addLast("wsBridge", clientBridge);
        });
        upstreamChannel.eventLoop().execute(() -> {
            ChannelPipeline pipeline = upstreamChannel.pipeline();
            try { pipeline.remove(upstreamHandshakeCtx.handler()); } catch (Exception ignored) { }
            try { pipeline.remove("wsHttpCodec"); } catch (Exception ignored) { }
            try { pipeline.remove("wsAggregator"); } catch (Exception ignored) { }
            try { pipeline.remove("wsReadTimeout"); } catch (Exception ignored) { }
            pipeline.addLast("wsDecoder", new WebSocket13FrameDecoder(false, false, MAX_WEBSOCKET_FRAME_SIZE));
            pipeline.addLast("wsEncoder", new WebSocket13FrameEncoder(true));
            pipeline.addLast("wsBridge", upstreamBridge);
        });
    }

    private static void removeHttpHandlers(ChannelPipeline pipeline) {
        try { pipeline.remove(HttpObjectAggregator.class); } catch (Exception ignored) { }
        try { pipeline.remove(HttpServerCodec.class); } catch (Exception ignored) { }
        for (String name : List.of("idle", "wsReadTimeout")) {
            try { pipeline.remove(name); } catch (Exception ignored) { }
        }
        List<String> obsolete = new ArrayList<>();
        for (Map.Entry<String, ChannelHandler> entry : pipeline) {
            ChannelHandler handler = entry.getValue();
            if (handler instanceof ProxyServer.ProxyFrontendHandler
                    || handler instanceof ProxyServer.ProxyTunnelHandler) {
                obsolete.add(entry.getKey());
            }
        }
        for (String name : obsolete) {
            try { pipeline.remove(name); } catch (Exception ignored) { }
        }
    }

    private static WebSocketHandler.Opcode websocketOpcode(WebSocketFrame frame) {
        if (frame instanceof io.netty.handler.codec.http.websocketx.TextWebSocketFrame) return WebSocketHandler.Opcode.TEXT;
        if (frame instanceof io.netty.handler.codec.http.websocketx.BinaryWebSocketFrame) return WebSocketHandler.Opcode.BINARY;
        if (frame instanceof io.netty.handler.codec.http.websocketx.PingWebSocketFrame) return WebSocketHandler.Opcode.PING;
        if (frame instanceof io.netty.handler.codec.http.websocketx.PongWebSocketFrame) return WebSocketHandler.Opcode.PONG;
        if (frame instanceof io.netty.handler.codec.http.websocketx.CloseWebSocketFrame) return WebSocketHandler.Opcode.CLOSE;
        return WebSocketHandler.Opcode.CONTINUATION;
    }

    private final class WebSocketUpstreamHandshakeHandler
            extends SimpleChannelInboundHandler<FullHttpResponse> {
        private final ChannelHandlerContext clientCtx;
        private final FullHttpRequest upstreamRequest;
        private final String targetHost;
        private final int targetPort;
        private final boolean useSSL;

        private WebSocketUpstreamHandshakeHandler(ChannelHandlerContext clientCtx,
                                                   FullHttpRequest upstreamRequest,
                                                   String targetHost, int targetPort, boolean useSSL) {
            this.clientCtx = clientCtx;
            this.upstreamRequest = upstreamRequest;
            this.targetHost = targetHost;
            this.targetPort = targetPort;
            this.useSSL = useSSL;
        }

        @Override
        public void channelActive(ChannelHandlerContext ctx) {
            ctx.writeAndFlush(upstreamRequest).addListener(future -> {
                if (!future.isSuccess()) LOG.log(Level.FINE, "Failed to write WebSocket upstream handshake", future.cause());
            });
        }

        @Override
        protected void channelRead0(ChannelHandlerContext ctx, FullHttpResponse response) {
            if (response.status().code() != 101
                    || !"websocket".equalsIgnoreCase(response.headers().get(HttpHeaderNames.UPGRADE))) {
                sendErrorResponse(clientCtx, HttpResponseStatus.BAD_GATEWAY,
                        "WebSocket handshake rejected by target (HTTP " + response.status().code() + ")");
                ctx.close();
                return;
            }

            WebSocketHandler.WebSocketConnection connection = webSocketHandler.openConnection(
                    (useSSL ? "wss://" : "ws://") + targetHost + websocketPath(upstreamRequest.uri()), targetHost);
            DefaultFullHttpResponse clientResponse = new DefaultFullHttpResponse(
                    HttpVersion.HTTP_1_1, response.status());
            for (Map.Entry<String, String> header : response.headers()) {
                if (!header.getKey().equalsIgnoreCase(HttpHeaderNames.SEC_WEBSOCKET_EXTENSIONS.toString())) {
                    clientResponse.headers().add(header.getKey(), header.getValue());
                }
            }
            clientResponse.headers().set(HttpHeaderNames.CONTENT_LENGTH, 0);

            Channel upstreamChannel = ctx.channel();
            clientCtx.writeAndFlush(clientResponse).addListener(future -> {
                if (!future.isSuccess()) {
                    webSocketHandler.closeConnection(connection.getId());
                    upstreamChannel.close();
                    return;
                }
                webSocketChannels.add(clientCtx.channel());
                webSocketChannels.add(upstreamChannel);
                installWebSocketPipelines(clientCtx.channel(), upstreamChannel, connection, ctx);
            });
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            LOG.log(Level.WARNING, "WebSocket handshake failed", cause);
            sendErrorResponse(clientCtx, HttpResponseStatus.BAD_GATEWAY, "WebSocket handshake failed");
            ctx.close();
        }
    }

    private final class WebSocketBridgeHandler extends SimpleChannelInboundHandler<WebSocketFrame> {
        private final WebSocketHandler.WebSocketConnection connection;
        private final WebSocketHandler.Direction direction;
        private final Channel peer;

        private WebSocketBridgeHandler(WebSocketHandler.WebSocketConnection connection,
                                       WebSocketHandler.Direction direction, Channel peer) {
            this.connection = connection;
            this.direction = direction;
            this.peer = peer;
        }

        @Override
        protected void channelRead0(ChannelHandlerContext ctx, WebSocketFrame frame) {
            ByteBuf content = frame.content();
            byte[] payload = new byte[content.readableBytes()];
            content.getBytes(content.readerIndex(), payload);
            webSocketHandler.interceptFrame(connection.getId(), direction, websocketOpcode(frame),
                    payload, frame.isFinalFragment(), direction == WebSocketHandler.Direction.CLIENT_TO_SERVER);
            if (peer.isActive()) {
                peer.writeAndFlush(frame.retain());
            }
        }

        @Override
        public void channelInactive(ChannelHandlerContext ctx) {
            webSocketChannels.remove(ctx.channel());
            webSocketChannels.remove(peer);
            webSocketHandler.closeConnection(connection.getId());
            if (peer.isActive()) peer.close();
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            LOG.log(Level.FINE, "WebSocket frame bridge failed", cause);
            ctx.close();
        }
    }

    // ========== Backend Response Handler ==========

    /**
     * Handles the response from the target server and relays it back to the client.
     */
    private class ProxyBackendHandler extends ChannelInboundHandlerAdapter {

        private final ChannelHandlerContext clientCtx;
        private final HttpRequestResponse requestHRR;
        private final Instant startTime;
        private boolean connected;

        @Override
        public void channelActive(ChannelHandlerContext ctx) {
            connected = true;
            ctx.fireChannelActive();
        }

        @Override
        public void channelInactive(ChannelHandlerContext ctx) {
            // Streaming responses already have a status. Never append an error
            // document to a download after response headers have been sent.
            if (connected && requestHRR.getStatusCode() <= 0) {
                upstreamFailure(clientCtx, requestHRR, startTime,
                        "The server closed the connection before completing its response.");
            }
            ctx.fireChannelInactive();
        }

        ProxyBackendHandler(ChannelHandlerContext clientCtx, HttpRequestResponse requestHRR, Instant startTime) {
            this.clientCtx = clientCtx;
            this.requestHRR = requestHRR;
            this.startTime = startTime;
        }

        @Override
        public void channelRead(ChannelHandlerContext ctx, Object msg) {
            if (msg instanceof FullHttpResponse nettyResponse) {
                try {
                    processResponse(nettyResponse);
                } finally {
                    ReferenceCountUtil.release(msg);
                    ctx.close();
                }
            } else {
                ReferenceCountUtil.release(msg);
            }
        }

        private void processResponse(FullHttpResponse nettyResponse) {
            // Populate response fields in the HRR
            requestHRR.setStatusCode(nettyResponse.status().code());
            requestHRR.setStatusReason(nettyResponse.status().reasonPhrase());

            Map<String, List<String>> responseHeaders = new LinkedHashMap<>();
            for (Map.Entry<String, String> entry : nettyResponse.headers()) {
                responseHeaders.computeIfAbsent(entry.getKey(), k -> new ArrayList<>()).add(entry.getValue());
            }
            requestHRR.setResponseHeaders(responseHeaders);

            byte[] body = new byte[nettyResponse.content().readableBytes()];
            nettyResponse.content().readBytes(body);
            requestHRR.setResponseBody(body);

            // Extract MIME type
            String contentType = nettyResponse.headers().get(HttpHeaderNames.CONTENT_TYPE);
            if (contentType != null) {
                int semi = contentType.indexOf(';');
                requestHRR.setMimeType(semi > 0 ? contentType.substring(0, semi).trim() : contentType.trim());
            }

            requestHRR.setContentLength(body.length);
            requestHRR.setDuration(java.time.Duration.between(startTime, Instant.now()).toMillis());

            // Notify response listeners
            HttpRequestResponse finalResponse = notifyResponseListeners(requestHRR);
            if (finalResponse == null) {
                clientCtx.close();
                return;
            }

            // Build Netty response to send back to client
            ByteBuf content = Unpooled.wrappedBuffer(
                    finalResponse.getResponseBody() != null ? finalResponse.getResponseBody() : new byte[0]);
            DefaultFullHttpResponse clientResponse = new DefaultFullHttpResponse(
                    HttpVersion.HTTP_1_1,
                    HttpResponseStatus.valueOf(finalResponse.getStatusCode()),
                    content);

            // Copy response headers
            if (finalResponse.getResponseHeaders() != null) {
                for (var entry : finalResponse.getResponseHeaders().entrySet()) {
                    String headerName = entry.getKey();
                    // Skip transfer-encoding since we're sending full content
                    if (headerName.equalsIgnoreCase("Transfer-Encoding")) continue;
                    for (String val : entry.getValue()) {
                        clientResponse.headers().add(headerName, val);
                    }
                }
            }

            // Ensure Content-Length is set
            clientResponse.headers().set(HttpHeaderNames.CONTENT_LENGTH, content.readableBytes());

            clientCtx.writeAndFlush(clientResponse).addListener(f -> {
                if (!f.isSuccess()) ReferenceCountUtil.release(clientResponse);
            });

            // Offer the completed pair to the passive scanner, off the event loop. We hand
            // the handler a defensive copy so passive-scan analysis can never mutate the
            // response the proxy is delivering, and dispatch on our own bounded pool so a
            // slow handler cannot stall the event loop.
            final Consumer<HttpRequestResponse> handler = passiveScanHandler;
            if (handler != null) {
                try {
                    passiveScanPool.execute(() -> {
                        try {
                            handler.accept(finalResponse.copy());
                        } catch (Exception e) {
                            LOG.log(Level.FINE, "Passive-scan handler threw", e);
                        }
                    });
                } catch (Exception e) {
                    LOG.log(Level.FINE, "Passive-scan queue unavailable", e);
                }
            }
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            LOG.log(Level.FINE, "Backend connection error", cause);
            String message = (cause instanceof ReadTimeoutException)
                    ? "Read timeout waiting for target server"
                    : "The upstream connection failed.";
            upstreamFailure(clientCtx, requestHRR, startTime, message);
            ctx.close();
        }
    }

    // ========== Helper Methods ==========

    /**
     * Convert a Netty FullHttpRequest to an HttpRequestResponse.
     */
    private HttpRequestResponse nettyRequestToHRR(FullHttpRequest nettyRequest, boolean isHttps,
                                                   String overrideHost, int overridePort) {
        HttpRequestResponse hrr = new HttpRequestResponse();
        hrr.setMethod(nettyRequest.method().name());
        hrr.setProtocol(nettyRequest.protocolVersion().text());
        hrr.setTimestamp(Instant.now());

        // Extract headers
        Map<String, List<String>> headers = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : nettyRequest.headers()) {
            headers.computeIfAbsent(entry.getKey(), k -> new ArrayList<>()).add(entry.getValue());
        }
        hrr.setRequestHeaders(headers);

        // Extract body
        byte[] body = new byte[nettyRequest.content().readableBytes()];
        nettyRequest.content().readBytes(body);
        hrr.setRequestBody(body);

        // Determine host/port
        String host = overrideHost;
        int port = overridePort;
        String hostHeader = nettyRequest.headers().get(HttpHeaderNames.HOST);
        if (hostHeader != null && (host == null || host.isEmpty())) {
            if (hostHeader.contains(":")) {
                String[] hp = hostHeader.split(":", 2);
                host = hp[0];
                try { port = Integer.parseInt(hp[1]); } catch (NumberFormatException ignored) {}
            } else {
                host = hostHeader;
            }
        }
        if (host == null) host = "localhost";
        hrr.setHost(host);
        hrr.setPort(port);

        // Build path and URL
        String uri = nettyRequest.uri();
        if (uri.startsWith("http://") || uri.startsWith("https://")) {
            hrr.setUrl(uri);
            hrr.setPath(HttpParser.extractPath(uri));
        } else {
            hrr.setPath(uri);
            String scheme = isHttps ? "https" : "http";
            boolean defaultPort = (scheme.equals("http") && port == 80)
                    || (scheme.equals("https") && port == 443);
            hrr.setUrl(scheme + "://" + host + (defaultPort ? "" : ":" + port) + uri);
        }

        // Check scope
        hrr.setInScope(ScopeManager.getInstance().isInScope(hrr.getUrl()));

        return hrr;
    }

    /**
     * Forward a request to the target server.
     */
    private static final int HISTORY_LIMIT = 10 * 1024 * 1024;

    // A download should not have to fit in the history database. Stream large
    // and unknown-length files with bounded buffering and retain metadata only.
    private final class DownloadRelay extends ChannelInboundHandlerAdapter {
        private final ChannelHandlerContext browser;
        private final HttpRequestResponse item;
        private final Instant started;
        private boolean streaming, complete;
        private long count;
        private final ChannelFutureListener disconnect = f -> closeSource();
        private ChannelHandlerContext source;
        DownloadRelay(ChannelHandlerContext browser, HttpRequestResponse item, Instant started) {
            this.browser = browser;
            this.item = item;
            this.started = started;
        }
        private void closeSource() { if (source != null) source.close(); }
        @Override public void channelRead(ChannelHandlerContext ctx, Object msg) {
            if (msg instanceof HttpResponse r && r.status().code() >= 200
                    && !"HEAD".equalsIgnoreCase(item.getMethod()) && r.status().code() != 304
                    && r.status().code() != 204) {
                long size = HttpUtil.getContentLength(r, -1);
                if (size > HISTORY_LIMIT || (size < 0 &&
                        (r.headers().contains(HttpHeaderNames.CONTENT_DISPOSITION)
                        || java.util.Objects.toString(r.headers().get(HttpHeaderNames.CONTENT_TYPE), "")
                            .startsWith("application/octet-stream")))) {
                    streaming = true;
                    source = ctx;
                    browser.channel().closeFuture().addListener(disconnect);
                    ctx.channel().config().setAutoRead(false);
                    item.setStatusCode(r.status().code());
                    item.setStatusReason(r.status().reasonPhrase());
                    String type = r.headers().get(HttpHeaderNames.CONTENT_TYPE);
                    if (type != null) item.setMimeType(type.split(";",2)[0]);
                    Map<String,List<String>> headers = new LinkedHashMap<>();
                    r.headers().forEach(e -> headers.computeIfAbsent(e.getKey(), k -> new ArrayList<>()).add(e.getValue()));
                    item.setResponseHeaders(headers);
                    if (size < 0) HttpUtil.setTransferEncodingChunked(r,true);
                    HttpUtil.setKeepAlive(r,true);
                }
            }
            if (!streaming) { ctx.fireChannelRead(msg); return; }
            if (msg instanceof HttpContent part && !part.decoderResult().isSuccess()) {
                ReferenceCountUtil.release(msg);
                browser.close();
                ctx.close();
                return;
            }
            if (msg instanceof HttpContent data) count += data.content().readableBytes();
            complete = msg instanceof LastHttpContent;
            browser.writeAndFlush(msg).addListener(ChannelFutureListener.CLOSE_ON_FAILURE);
            if (complete) {
                item.setContentLength((int)Math.min(Integer.MAX_VALUE,count));
                item.setDuration(java.time.Duration.between(started, Instant.now()).toMillis());
                notifyResponseListeners(item);
                ctx.close();
            }
        }
        @Override public void channelReadComplete(ChannelHandlerContext ctx) {
            if (!streaming) { ctx.fireChannelReadComplete(); return; }
            if (!complete) browser.writeAndFlush(Unpooled.EMPTY_BUFFER).addListener(f -> {
                if (f.isSuccess()) ctx.read(); else ctx.close();
            });
        }
        @Override public void channelInactive(ChannelHandlerContext ctx) {
            if (streaming) {
                browser.channel().closeFuture().removeListener(disconnect);
                if (!complete) browser.close();
            }
            ctx.fireChannelInactive();
        }
        @Override public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            if (!streaming) ctx.fireExceptionCaught(cause);
            else { browser.close(); ctx.close(); }
        }
    }

    private void forwardRequest(ChannelHandlerContext clientCtx, HttpRequestResponse hrr,
                                 String targetHost, int targetPort, boolean useSSL, Instant startTime) {
        Bootstrap bootstrap = new Bootstrap();
        bootstrap.group(clientCtx.channel().eventLoop())
                .channel(NioSocketChannel.class)
                .option(ChannelOption.SO_REUSEADDR, true)
                .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, 10000)
                .handler(new ChannelInitializer<SocketChannel>() {
                    @Override
                    protected void initChannel(SocketChannel ch) throws Exception {
                        ChannelPipeline pipeline = ch.pipeline();
                        if (useSSL) {
                            // Upstream TLS is validated against the JVM trust store by
                            // default. Validation is skipped only when the operator has
                            // explicitly opted in via SSLContextManager.
                            boolean insecure = SSLContextManager.getInstance().isAllowInsecureUpstreamTls();
                            SslContextBuilder builder = SslContextBuilder.forClient();
                            if (insecure) {
                                builder.trustManager(InsecureTrustManagerFactory.INSTANCE);
                            }
                            SslContext sslCtx = builder.build();
                            SslHandler sslHandler = sslCtx.newHandler(ch.alloc(), targetHost, targetPort);
                            if (!insecure) {
                                // Netty does not verify the hostname by itself; enable
                                // HTTPS endpoint identification so a valid certificate for
                                // the wrong host is rejected.
                                SSLEngine engine = sslHandler.engine();
                                SSLParameters params = engine.getSSLParameters();
                                params.setEndpointIdentificationAlgorithm("HTTPS");
                                engine.setSSLParameters(params);
                            }
                            pipeline.addLast(sslHandler);
                        }
                        pipeline.addLast(new ReadTimeoutHandler(60, TimeUnit.SECONDS));
                        pipeline.addLast(new HttpClientCodec());
                        pipeline.addLast(new DownloadRelay(clientCtx, hrr, startTime));
                        pipeline.addLast(new HttpObjectAggregator(HISTORY_LIMIT));
                        pipeline.addLast(new ProxyBackendHandler(clientCtx, hrr, startTime));
                    }
                });

        bootstrap.connect(targetHost, targetPort).addListener((ChannelFutureListener) future -> {
            if (future.isSuccess()) {
                // Build outgoing Netty request
                String path = hrr.getPath() != null ? hrr.getPath() : "/";
                ByteBuf content = Unpooled.wrappedBuffer(
                        hrr.getRequestBody() != null ? hrr.getRequestBody() : new byte[0]);
                DefaultFullHttpRequest outgoing = new DefaultFullHttpRequest(
                        HttpVersion.HTTP_1_1,
                        HttpMethod.valueOf(hrr.getMethod()),
                        path, content);

                // Copy request headers
                if (hrr.getRequestHeaders() != null) {
                    for (var entry : hrr.getRequestHeaders().entrySet()) {
                        for (String val : entry.getValue()) {
                            outgoing.headers().add(entry.getKey(), val);
                        }
                    }
                }

                // Ensure Host header is set
                if (!outgoing.headers().contains(HttpHeaderNames.HOST)) {
                    outgoing.headers().set(HttpHeaderNames.HOST, targetHost);
                }

                outgoing.headers().set(HttpHeaderNames.CONTENT_LENGTH, content.readableBytes());

                future.channel().writeAndFlush(outgoing).addListener(ChannelFutureListener.CLOSE_ON_FAILURE);
            } else {
                LOG.log(Level.WARNING, "Failed to connect to " + targetHost + ":" + targetPort,
                        future.cause());
                upstreamFailure(clientCtx, hrr, startTime, "Could not connect to the server.");
            }
        });
    }

    private void upstreamFailure(ChannelHandlerContext client, HttpRequestResponse item,
                                 Instant start, String reason) {
        if (item.getStatusCode() > 0) return;
        item.setStatusCode(502);
        item.setStatusReason("IronSuite Bad Gateway");
        item.setDuration(java.time.Duration.between(start, Instant.now()).toMillis());
        item.setMimeType("text/plain");
        byte[] body = ("IronSuite proxy: " + reason).getBytes(StandardCharsets.UTF_8);
        item.setResponseBody(body);
        item.setContentLength(body.length);
        item.setResponseHeaders(Map.of("Content-Type", List.of("text/plain; charset=UTF-8"),
                "Content-Length", List.of(String.valueOf(body.length)), "Connection", List.of("close")));
        if (client.channel().isActive()) {
            var error = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.BAD_GATEWAY,
                    Unpooled.wrappedBuffer(body));
            item.getResponseHeaders().forEach((name, values) -> error.headers().set(name, values));
            client.writeAndFlush(error).addListener(ChannelFutureListener.CLOSE);
        }
        notifyResponseListeners(item);
    }

    /**
     * Notify all listeners of an incoming request.
     */
    private HttpRequestResponse notifyRequestListeners(HttpRequestResponse request) {
        if (listeners.isEmpty()) return request;

        HttpRequestResponse current = request;
        for (ProxyListener listener : listeners) {
            try {
                current = listener.onRequest(current);
                if (current == null) return null; // Request dropped
            } catch (Exception e) {
                LOG.log(Level.WARNING, "Error in proxy request listener", e);
            }
        }
        return current;
    }

    /**
     * Notify all listeners of an incoming response.
     */
    private HttpRequestResponse notifyResponseListeners(HttpRequestResponse response) {
        if (listeners.isEmpty()) return response;

        HttpRequestResponse current = response;
        for (ProxyListener listener : listeners) {
            try {
                current = listener.onResponse(current);
                if (current == null) return null; // Response dropped
            } catch (Exception e) {
                LOG.log(Level.WARNING, "Error in proxy response listener", e);
            }
        }
        return current;
    }

    /**
     * Send an error response to the client.
     */
    private static void sendErrorResponse(ChannelHandlerContext ctx, HttpResponseStatus status, String message) {
        byte[] body = ("<html><body><h1>%d %s</h1><p>%s</p><hr><p>IronSuite Proxy</p></body></html>"
                .formatted(status.code(), status.reasonPhrase(), message))
                .getBytes(StandardCharsets.UTF_8);

        DefaultFullHttpResponse response = new DefaultFullHttpResponse(
                HttpVersion.HTTP_1_1, status, Unpooled.wrappedBuffer(body));
        response.headers().set(HttpHeaderNames.CONTENT_TYPE, "text/html; charset=UTF-8");
        response.headers().set(HttpHeaderNames.CONTENT_LENGTH, body.length);
        response.headers().set(HttpHeaderNames.CONNECTION, HttpHeaderValues.CLOSE);

        ctx.writeAndFlush(response).addListener(ChannelFutureListener.CLOSE);
    }
}
