/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.AsynchronousServerSocketChannel;
import java.nio.channels.AsynchronousSocketChannel;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLEngineResult.Status;

import org.junit.After;
import org.junit.Assert;
import org.junit.Test;

/**
 * White-box regression test for CVE-2024-38286. A malicious TLS peer can drive
 * the server's {@link SSLEngine} into a state where {@code unwrap()} repeatedly
 * reports {@link HandshakeStatus#NEED_WRAP} (e.g. a flood of TLS 1.3 key update
 * requests) while the resulting handshake data is never wrapped, causing
 * unbounded buffering of handshake data inside the engine. The fix throttles
 * this: {@link SecureNioChannel} wraps the handshake data immediately when it
 * can and refuses to buffer a second pending handshake wrap, while
 * {@link SecureNio2Channel} caps the number of queued handshake wraps.
 *
 * Every code site changed by the fix is exercised:
 * <ul>
 * <li>{@code SecureNioChannel.read(ByteBuffer)}</li>
 * <li>{@code SecureNioChannel.read(ByteBuffer[], int, int)}</li>
 * <li>{@code SecureNioChannel.write(ByteBuffer)} (clears the pending flag)</li>
 * <li>{@code SecureNio2Channel} read/unwrap (bounded wrap queue)</li>
 * <li>{@code SecureNio2Channel} wrap (resets the wrap queue length)</li>
 * <li>{@code SecureNio2Channel.reset(...)} (resets the wrap queue length)</li>
 * </ul>
 */
public class TestSecureNioChannelHandshakeWrap {

    private static final int NIO2_LIMIT = 100;

    private ServerSocketChannel server;
    private SocketChannel client;
    private SocketChannel accepted;

    private AsynchronousServerSocketChannel asyncServer;
    private AsynchronousSocketChannel asyncClient;
    private AsynchronousSocketChannel asyncAccepted;

    @After
    public void tearDown() {
        close(client);
        close(accepted);
        close(server);
        close(asyncClient);
        close(asyncAccepted);
        close(asyncServer);
    }

    private static void close(java.io.Closeable c) {
        if (c != null) {
            try {
                c.close();
            } catch (IOException ignore) {
                // ignore
            }
        }
    }

    /**
     * The blocking read side of a loopback pair, primed with some bytes so that
     * {@code sc.read(netInBuffer)} in {@link SecureNioChannel#read(ByteBuffer)}
     * returns a positive value and the unwrap loop is entered.
     */
    private SocketChannel loopbackWithData() throws IOException {
        server = ServerSocketChannel.open();
        server.socket().bind(new InetSocketAddress(InetAddress.getByName("localhost"), 0));
        client = SocketChannel.open(new InetSocketAddress(InetAddress.getByName("localhost"),
                server.socket().getLocalPort()));
        accepted = server.accept();
        accepted.configureBlocking(true);
        // Feed some (encrypted-looking) bytes so the read side has data.
        client.write(ByteBuffer.wrap(new byte[] {1, 2, 3, 4, 5, 6, 7, 8}));
        return accepted;
    }

    /**
     * A connected {@link AsynchronousSocketChannel}, used only so that the
     * NIO2 write path has somewhere to flush to.
     */
    private AsynchronousSocketChannel asyncLoopback() throws Exception {
        asyncServer = AsynchronousServerSocketChannel.open();
        asyncServer.bind(new InetSocketAddress(InetAddress.getByName("localhost"), 0));
        asyncClient = AsynchronousSocketChannel.open();
        asyncClient.connect(asyncServer.getLocalAddress()).get();
        asyncAccepted = asyncServer.accept().get();
        return asyncAccepted;
    }

    /**
     * A minimal SSLEngine whose unwrap() always consumes the network input and
     * reports NEED_WRAP with an OK status - the loop condition CVE-2024-38286
     * exploits.
     */
    private static SSLEngine needWrapEngine() {
        return new NeedWrapSSLEngine();
    }

    /**
     * A SecureNioChannel over the given socket that always reports un-flushed
     * outbound data so the NEED_WRAP branch takes the "pending" path instead of
     * performing another handshakeWrap().
     */
    private static SecureNioChannel newPendingOutboundChannel(SocketChannel sc) {
        return new SecureNioChannel(sc, new SocketBufferHandler(8192, 8192, false),
                new NioSelectorPool(), new NioEndpoint()) {
            @Override
            public int getOutboundRemaining() {
                return 1;
            }
        };
    }

    private static void setProtected(Object target, Class<?> declaring, String name, Object value)
            throws Exception {
        Field f = declaring.getDeclaredField(name);
        f.setAccessible(true);
        f.set(target, value);
    }

    private static Object getProtected(Object target, Class<?> declaring, String name)
            throws Exception {
        Field f = declaring.getDeclaredField(name);
        f.setAccessible(true);
        return f.get(target);
    }

    private static void prepareNioChannel(SecureNioChannel channel, SSLEngine engine)
            throws Exception {
        setProtected(channel, SecureNioChannel.class, "sslEngine", engine);
        setProtected(channel, SecureNioChannel.class, "handshakeComplete", Boolean.TRUE);
    }

    // ---- SecureNioChannel (blocking NIO) ------------------------------------

    /**
     * When a second consecutive NEED_WRAP is reported while outbound data is
     * still pending, {@link SecureNioChannel#read(ByteBuffer)} must fail fast
     * rather than buffer more handshake wrap data.
     */
    @Test
    public void testNioReadRejectsPendingHandshakeWrap() throws Exception {
        SecureNioChannel channel = newPendingOutboundChannel(loopbackWithData());
        prepareNioChannel(channel, needWrapEngine());

        ByteBuffer dst = ByteBuffer.allocate(8192);
        // First read: a single NEED_WRAP with outbound pending sets the flag.
        channel.read(dst);
        // Prime more data so the second read enters the unwrap loop again.
        client.write(ByteBuffer.wrap(new byte[] {9, 10, 11, 12}));
        // Second read: NEED_WRAP is reported again while a wrap is still
        // pending, so the throttle must fail fast rather than keep buffering.
        try {
            channel.read(dst);
            Assert.fail("Expected IOException for pending handshake wrap");
        } catch (IOException e) {
            Assert.assertTrue("Unexpected message: " + e.getMessage(),
                    e.getMessage() != null && e.getMessage().contains("handshake"));
        }
    }

    /**
     * The same attack delivered through the scattering read used elsewhere in
     * the connector. {@link SecureNioChannel#read(ByteBuffer[], int, int)}
     * carries an identical NEED_WRAP branch and must be throttled too.
     */
    @Test
    public void testNioScatteringReadRejectsPendingHandshakeWrap() throws Exception {
        SecureNioChannel channel = newPendingOutboundChannel(loopbackWithData());
        prepareNioChannel(channel, needWrapEngine());

        ByteBuffer[] dsts = new ByteBuffer[] { ByteBuffer.allocate(8192) };
        channel.read(dsts, 0, 1);
        client.write(ByteBuffer.wrap(new byte[] {9, 10, 11, 12}));
        try {
            channel.read(dsts, 0, 1);
            Assert.fail("Expected IOException for pending handshake wrap");
        } catch (IOException e) {
            Assert.assertTrue("Unexpected message: " + e.getMessage(),
                    e.getMessage() != null && e.getMessage().contains("handshake"));
        }
    }

    /**
     * A single NEED_WRAP must not, on its own, trip the guard.
     */
    @Test
    public void testNioSingleNeedWrapDoesNotThrow() throws Exception {
        SecureNioChannel channel = newPendingOutboundChannel(loopbackWithData());
        // Engine reports NEED_WRAP once then OK/FINISHED afterwards.
        prepareNioChannel(channel, new NeedWrapSSLEngine(1));

        ByteBuffer dst = ByteBuffer.allocate(8192);
        // First NEED_WRAP should set the pending flag but not throw.
        channel.read(dst);
    }

    /**
     * A completed application level wrap includes any pending handshake data,
     * so it must clear the pending flag. Without the reset a long lived
     * connection that legitimately re-keys more than once would be killed.
     */
    @Test
    public void testNioWrapClearsPendingHandshakeWrap() throws Exception {
        SecureNioChannel channel = newPendingOutboundChannel(loopbackWithData());
        prepareNioChannel(channel, needWrapEngine());

        ByteBuffer dst = ByteBuffer.allocate(8192);
        channel.read(dst);
        Assert.assertEquals(Boolean.TRUE,
                getProtected(channel, SecureNioChannel.class, "needHandshakeWrap"));

        // Drain the network output buffer so write() does not need the socket.
        ByteBuffer netOutBuffer =
                (ByteBuffer) getProtected(channel, SecureNioChannel.class, "netOutBuffer");
        netOutBuffer.position(netOutBuffer.limit());

        channel.write(ByteBuffer.allocate(16));
        Assert.assertEquals(Boolean.FALSE,
                getProtected(channel, SecureNioChannel.class, "needHandshakeWrap"));

        // A further NEED_WRAP is therefore allowed again.
        client.write(ByteBuffer.wrap(new byte[] {9, 10, 11, 12}));
        channel.read(dst);
    }

    /**
     * When there is no un-flushed outbound data the NEED_WRAP is handled
     * immediately by an explicit handshakeWrap() rather than being queued, so
     * nothing accumulates and no exception is thrown.
     */
    @Test
    public void testNioNeedWrapWithEmptyOutboundIsWrappedImmediately() throws Exception {
        SecureNioChannel channel = new SecureNioChannel(loopbackWithData(),
                new SocketBufferHandler(8192, 8192, false), new NioSelectorPool(), new NioEndpoint());
        NeedWrapSSLEngine engine = new NeedWrapSSLEngine();
        prepareNioChannel(channel, engine);

        // Make the real (un-overridden) getOutboundRemaining() report 0.
        ByteBuffer netOutBuffer =
                (ByteBuffer) getProtected(channel, SecureNioChannel.class, "netOutBuffer");
        netOutBuffer.position(netOutBuffer.limit());

        ByteBuffer dst = ByteBuffer.allocate(8192);
        channel.read(dst);

        Assert.assertTrue("handshakeWrap() should have been performed", engine.getWrapCount() > 0);
        Assert.assertEquals(Boolean.FALSE,
                getProtected(channel, SecureNioChannel.class, "needHandshakeWrap"));
    }

    // ---- SecureNio2Channel (async NIO2) -------------------------------------

    private static SecureNio2Channel newNio2Channel(SSLEngine engine, int netInBytes)
            throws Exception {
        SecureNio2Channel channel =
                new SecureNio2Channel(new SocketBufferHandler(8192, 8192, false), new Nio2Endpoint());
        setProtected(channel, SecureNio2Channel.class, "sslEngine", engine);
        setProtected(channel, SecureNio2Channel.class, "handshakeComplete", Boolean.TRUE);
        fillNetInBuffer(channel, netInBytes);
        return channel;
    }

    private static void fillNetInBuffer(SecureNio2Channel channel, int bytes) throws Exception {
        ByteBuffer netInBuffer =
                (ByteBuffer) getProtected(channel, SecureNio2Channel.class, "netInBuffer");
        for (int i = 0; i < bytes; i++) {
            netInBuffer.put((byte) i);
        }
    }

    private static int nio2QueueLength(SecureNio2Channel channel) throws Exception {
        return ((AtomicInteger) getProtected(channel, SecureNio2Channel.class,
                "handshakeWrapQueueLength")).get();
    }

    /**
     * The NIO2 form of the attack: an SSLEngine that keeps reporting NEED_WRAP
     * for every unwrap() must not be allowed to queue an unbounded amount of
     * handshake wrap data. Once the limit is passed the connection is failed.
     */
    @Test
    public void testNio2ReadThrottlesHandshakeWrapQueue() throws Exception {
        // One byte consumed per unwrap() so a single read drives many NEED_WRAP
        // reports, exactly as a flood of tiny key update records would.
        SecureNio2Channel channel = newNio2Channel(new NeedWrapSSLEngine(Integer.MAX_VALUE, 1),
                NIO2_LIMIT * 2);

        Future<Integer> future = channel.read(ByteBuffer.allocate(8192));
        try {
            future.get();
            Assert.fail("Expected ExecutionException once the wrap queue limit was exceeded");
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            Assert.assertTrue("Unexpected cause: " + cause, cause instanceof IOException);
            Assert.assertTrue("Unexpected message: " + cause.getMessage(),
                    cause.getMessage() != null && cause.getMessage().contains("queue"));
        }
    }

    /**
     * Negative control: a number of NEED_WRAP reports below the limit must be
     * tolerated.
     */
    @Test
    public void testNio2ReadBelowLimitDoesNotThrow() throws Exception {
        int count = NIO2_LIMIT / 2;
        SecureNio2Channel channel =
                newNio2Channel(new NeedWrapSSLEngine(Integer.MAX_VALUE, 1), count);

        Integer read = channel.read(ByteBuffer.allocate(8192)).get();
        Assert.assertEquals(0, read.intValue());
        Assert.assertEquals(count, nio2QueueLength(channel));
    }

    /**
     * The counter must survive across reads, otherwise an attacker simply
     * spreads the NEED_WRAP reports over several network reads and the limit
     * never bites.
     */
    @Test
    public void testNio2WrapQueueAccumulatesAcrossReads() throws Exception {
        int perRead = (NIO2_LIMIT / 2) + 10;
        SecureNio2Channel channel =
                newNio2Channel(new NeedWrapSSLEngine(Integer.MAX_VALUE, 1), perRead);

        Assert.assertEquals(0, channel.read(ByteBuffer.allocate(8192)).get().intValue());
        Assert.assertEquals(perRead, nio2QueueLength(channel));

        fillNetInBuffer(channel, perRead);
        try {
            channel.read(ByteBuffer.allocate(8192)).get();
            Assert.fail("Expected ExecutionException once the wrap queue limit was exceeded");
        } catch (ExecutionException e) {
            Assert.assertTrue("Unexpected cause: " + e.getCause(),
                    e.getCause() instanceof IOException);
        }
    }

    /**
     * A successful wrap() flushes any queued handshake data, so the queue
     * length must be reset - a legitimate connection that re-keys many times
     * over its life must not be closed.
     */
    @Test
    public void testNio2WrapResetsQueueLength() throws Exception {
        int perRead = (NIO2_LIMIT / 2) + 10;
        SecureNio2Channel channel =
                newNio2Channel(new NeedWrapSSLEngine(Integer.MAX_VALUE, 1), perRead);
        setProtected(channel, Nio2Channel.class, "sc", asyncLoopback());

        Assert.assertEquals(0, channel.read(ByteBuffer.allocate(8192)).get().intValue());
        Assert.assertEquals(perRead, nio2QueueLength(channel));

        // Drain the network output buffer so that wrap() is actually performed.
        ByteBuffer netOutBuffer =
                (ByteBuffer) getProtected(channel, SecureNio2Channel.class, "netOutBuffer");
        netOutBuffer.position(netOutBuffer.limit());

        channel.write(ByteBuffer.allocate(16)).get();
        Assert.assertEquals(0, nio2QueueLength(channel));

        // Which means the same number of NEED_WRAP reports is accepted again.
        fillNetInBuffer(channel, perRead);
        Assert.assertEquals(0, channel.read(ByteBuffer.allocate(8192)).get().intValue());
        Assert.assertEquals(perRead, nio2QueueLength(channel));
    }

    /**
     * Channels are recycled. The queue length accumulated on a previous
     * connection must not count against the next one.
     */
    @Test
    public void testNio2ResetClearsQueueLength() throws Exception {
        int perRead = (NIO2_LIMIT / 2) + 10;
        SecureNio2Channel channel =
                newNio2Channel(new NeedWrapSSLEngine(Integer.MAX_VALUE, 1), perRead);

        Assert.assertEquals(0, channel.read(ByteBuffer.allocate(8192)).get().intValue());
        Assert.assertEquals(perRead, nio2QueueLength(channel));

        channel.reset(null, null);
        Assert.assertEquals(0, nio2QueueLength(channel));
    }

    /**
     * The wrap-queue limit must exist and be a sane, bounded value.
     */
    @Test
    public void testNio2HasBoundedWrapQueueLimit() throws Exception {
        Field limit = SecureNio2Channel.class.getDeclaredField("HANDSHAKE_WRAP_QUEUE_LENGTH_LIMIT");
        limit.setAccessible(true);
        Assert.assertTrue(Modifier.isStatic(limit.getModifiers()));
        int value = limit.getInt(null);
        Assert.assertTrue("Limit must be positive", value > 0);
        Assert.assertTrue("Limit must be bounded", value <= 1000);
        Assert.assertEquals(NIO2_LIMIT, value);

        Field counter = SecureNio2Channel.class.getDeclaredField("handshakeWrapQueueLength");
        Assert.assertEquals(AtomicInteger.class, counter.getType());
        Assert.assertTrue("Counter must be final", Modifier.isFinal(counter.getModifiers()));
    }

    /**
     * {@link SecureNioChannel} must carry the pending-wrap guard field.
     */
    @Test
    public void testNioHasPendingWrapField() throws Exception {
        Field f = SecureNioChannel.class.getDeclaredField("needHandshakeWrap");
        Assert.assertEquals(boolean.class, f.getType());
    }

    /**
     * The new resource strings for the throttle must resolve.
     */
    @Test
    public void testMessagesResolve() {
        org.apache.tomcat.util.res.StringManager sm =
                org.apache.tomcat.util.res.StringManager.getManager(
                        SecureNioChannel.class.getPackage().getName());
        Assert.assertNotNull(sm.getString("channel.nio.ssl.handshakeWrapPending"));
        Assert.assertNotNull(sm.getString("channel.nio.ssl.handshakeWrapQueueTooLong"));
        Assert.assertNotEquals("channel.nio.ssl.handshakeWrapPending",
                sm.getString("channel.nio.ssl.handshakeWrapPending"));
        Assert.assertNotEquals("channel.nio.ssl.handshakeWrapQueueTooLong",
                sm.getString("channel.nio.ssl.handshakeWrapQueueTooLong"));
    }

    /**
     * Sanity check that the loopback harness works so a real read is exercised.
     */
    @Test
    public void testHarnessProducesData() throws Exception {
        SocketChannel sc = loopbackWithData();
        ByteBuffer b = ByteBuffer.allocate(16);
        int n = sc.read(b);
        Assert.assertTrue(n > 0);
    }

    /**
     * An SSLEngine stub whose unwrap() drains the source buffer and reports
     * NEED_WRAP for the first {@code needWrapCount} calls (default: always).
     * wrap() consumes all of its input (but produces no network data) so the
     * write paths complete.
     */
    private static class NeedWrapSSLEngine extends SSLEngine {

        private final int needWrapCount;
        private final int bytesPerUnwrap;
        private int calls = 0;
        private int wrapCalls = 0;

        NeedWrapSSLEngine() {
            this(Integer.MAX_VALUE);
        }

        NeedWrapSSLEngine(int needWrapCount) {
            this(needWrapCount, 0);
        }

        /**
         * @param needWrapCount  number of unwrap() calls that report NEED_WRAP
         * @param bytesPerUnwrap bytes consumed per unwrap(), or zero to consume
         *                       everything that is available
         */
        NeedWrapSSLEngine(int needWrapCount, int bytesPerUnwrap) {
            this.needWrapCount = needWrapCount;
            this.bytesPerUnwrap = bytesPerUnwrap;
        }

        int getWrapCount() {
            return wrapCalls;
        }

        @Override
        public SSLEngineResult unwrap(ByteBuffer src, ByteBuffer[] dsts, int offset, int length) {
            // Consume the available network input so the do/while loop keeps
            // iterating without a BUFFER_UNDERFLOW break on the first pass.
            int consumed;
            if (bytesPerUnwrap > 0) {
                consumed = Math.min(bytesPerUnwrap, src.remaining());
                src.position(src.position() + consumed);
            } else {
                consumed = src.remaining();
                src.position(src.limit());
            }
            HandshakeStatus hs = (++calls <= needWrapCount)
                    ? HandshakeStatus.NEED_WRAP
                    : HandshakeStatus.FINISHED;
            return new SSLEngineResult(Status.OK, hs, consumed, 0);
        }

        @Override
        public SSLEngineResult wrap(ByteBuffer[] srcs, int offset, int length, ByteBuffer dst) {
            wrapCalls++;
            int consumed = 0;
            for (int i = offset; i < offset + length; i++) {
                consumed += srcs[i].remaining();
                srcs[i].position(srcs[i].limit());
            }
            return new SSLEngineResult(Status.OK, HandshakeStatus.NOT_HANDSHAKING, consumed, 0);
        }

        @Override
        public javax.net.ssl.SSLSession getSession() {
            return null;
        }

        // ---- unused abstract methods ----
        @Override
        public void beginHandshake() {
        }

        @Override
        public void closeInbound() {
        }

        @Override
        public boolean isInboundDone() {
            return false;
        }

        @Override
        public void closeOutbound() {
        }

        @Override
        public boolean isOutboundDone() {
            return false;
        }

        @Override
        public String[] getSupportedCipherSuites() {
            return new String[0];
        }

        @Override
        public String[] getEnabledCipherSuites() {
            return new String[0];
        }

        @Override
        public void setEnabledCipherSuites(String[] suites) {
        }

        @Override
        public String[] getSupportedProtocols() {
            return new String[0];
        }

        @Override
        public String[] getEnabledProtocols() {
            return new String[0];
        }

        @Override
        public void setEnabledProtocols(String[] protocols) {
        }

        @Override
        public Runnable getDelegatedTask() {
            return null;
        }

        @Override
        public HandshakeStatus getHandshakeStatus() {
            return HandshakeStatus.NEED_WRAP;
        }

        @Override
        public void setUseClientMode(boolean mode) {
        }

        @Override
        public boolean getUseClientMode() {
            return false;
        }

        @Override
        public void setNeedClientAuth(boolean need) {
        }

        @Override
        public boolean getNeedClientAuth() {
            return false;
        }

        @Override
        public void setWantClientAuth(boolean want) {
        }

        @Override
        public boolean getWantClientAuth() {
            return false;
        }

        @Override
        public void setEnableSessionCreation(boolean flag) {
        }

        @Override
        public boolean getEnableSessionCreation() {
            return false;
        }
    }
}
