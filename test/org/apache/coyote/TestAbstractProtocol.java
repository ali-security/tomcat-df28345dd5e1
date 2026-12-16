/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.CompletionHandler;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

import javax.servlet.ServletInputStream;
import javax.servlet.ServletOutputStream;
import javax.servlet.http.HttpUpgradeHandler;
import javax.servlet.http.WebConnection;

import org.junit.Assert;
import org.junit.Test;

import org.apache.coyote.http11.upgrade.InternalHttpUpgradeHandler;
import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.net.AbstractEndpoint.Handler.SocketState;
import org.apache.tomcat.util.net.ApplicationBufferHandler;
import org.apache.tomcat.util.net.NioChannel;
import org.apache.tomcat.util.net.NioEndpoint;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLSupport;
import org.apache.tomcat.util.net.SendfileDataBase;
import org.apache.tomcat.util.net.SendfileState;
import org.apache.tomcat.util.net.SocketBufferHandler;
import org.apache.tomcat.util.net.SocketEvent;
import org.apache.tomcat.util.net.SocketWrapperBase;

/**
 * Tests for {@link AbstractProtocol.ConnectionHandler}.
 * <p>
 * The tests in this class target CVE-2021-25122 (h2c request mix-up). When an
 * HTTP/1.1 connection is upgraded, any bytes the client has already pipelined
 * behind the upgrade request have to be handed over to the new protocol. Those
 * leftover bytes are exposed by {@link Processor#getLeftoverInput()} which, for
 * {@code Http11Processor}, returns a {@link ByteBuffer} that <em>wraps</em> (it
 * does not copy) the {@code Http11InputBuffer}'s internal {@code byte[]}.
 * <p>
 * {@code SocketWrapperBase.unRead()} is what copies those bytes out of that
 * shared array and into the connection's own read buffer. If the
 * {@code Http11Processor} is released back into the (connection handler wide)
 * pool of recycled processors <em>before</em> that copy is taken, another
 * connection's thread can take the very same processor out of the pool and
 * parse an unrelated request into the same array. The pending copy then hands
 * that other request's bytes to this connection - which is exactly the request
 * mix-up reported as CVE-2021-25122.
 */
public class TestAbstractProtocol {

    /**
     * The bytes this client pipelined behind its upgrade request. These are the
     * bytes that must survive the upgrade.
     */
    private static final byte[] PIPELINED_BY_THIS_CLIENT =
            "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);

    /**
     * The bytes another connection parses into the recycled processor's input
     * buffer while it sits in the shared pool. Deliberately the same length as
     * {@link #PIPELINED_BY_THIS_CLIENT} so that it completely overwrites the
     * region the leftover {@link ByteBuffer} points at.
     */
    private static final byte[] PARSED_BY_ANOTHER_CONNECTION =
            "GET /victim HTTP/1.1\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);

    /**
     * Offset of the leftover bytes within the processor's input buffer. Non-zero
     * because {@code Http11InputBuffer.getLeftover()} wraps the array from the
     * buffer's current position, which is past the request that was just read.
     */
    private static final int LEFTOVER_OFFSET = 8;


    /**
     * Direct HTTP/2 connection ({@code upgradeToken == null}): the leftover
     * input must be copied out of the HTTP/1.1 processor before that processor
     * is released into the shared pool.
     */
    @Test
    public void testLeftoverInputNotMixedUpOnDirectHttp2Upgrade() throws Exception {
        doTestLeftoverInputNotMixedUp(false);
    }


    /**
     * HTTP upgrade token present ({@code upgradeToken != null}, e.g. an
     * {@code Upgrade: h2c} request or a Servlet API upgrade): the leftover input
     * must be copied out of the HTTP/1.1 processor before that processor is
     * released into the shared pool.
     */
    @Test
    public void testLeftoverInputNotMixedUpOnTokenUpgrade() throws Exception {
        doTestLeftoverInputNotMixedUp(true);
    }


    /*
     * CVE-2021-43980: the connection handler must own the processor for as long
     * as process() is using it. Endpoint threads (poller, timeout, close) call
     * release(SocketWrapperBase), and if that recycled a processor that was
     * still in use, the processor went into the shared pool while in use and
     * could be handed to a second connection.
     */

    @Test
    public void testConcurrentReleaseDoesNotRecycleProcessorInUse() throws Exception {
        TesterProtocol protocol = new TesterProtocol(false);
        final AbstractProtocol.ConnectionHandler<NioChannel> handler =
                new AbstractProtocol.ConnectionHandler<>(protocol);
        final List<TesterCountingProcessor> created = new ArrayList<>();
        protocol.setProcessorFactory(new Supplier<Processor>() {
            @Override
            public Processor get() {
                TesterCountingProcessor p = new TesterCountingProcessor(SocketState.LONG);
                created.add(p);
                return p;
            }
        });

        final TesterSocketWrapper wrapper = new TesterSocketWrapper(protocol.getTesterEndpoint());
        TesterCountingProcessor processor = new TesterCountingProcessor(SocketState.OPEN);
        // While the request is being processed, the endpoint releases the
        // connection (e.g. it was closed or timed out on another thread).
        processor.setDuringProcess(new Runnable() {
            @Override
            public void run() {
                handler.release(wrapper);
            }
        });
        protocol.setHttp11Processor(processor);

        Assert.assertEquals(SocketState.OPEN, handler.process(wrapper, SocketEvent.OPEN_READ));
        Assert.assertEquals("The processor must be recycled exactly once, by the" +
                " thread that owns it", 1, processor.getRecycleCount());

        // The processor must be in the pool of recycled processors at most once,
        // so two new connections must not be served by the same processor.
        TesterSocketWrapper wrapper1 = new TesterSocketWrapper(protocol.getTesterEndpoint());
        TesterSocketWrapper wrapper2 = new TesterSocketWrapper(protocol.getTesterEndpoint());
        processor.setNextState(SocketState.LONG);
        processor.setDuringProcess(null);
        Assert.assertEquals(SocketState.LONG, handler.process(wrapper1, SocketEvent.OPEN_READ));
        Assert.assertEquals(SocketState.LONG, handler.process(wrapper2, SocketEvent.OPEN_READ));
        Assert.assertSame(wrapper1, processor.getLastWrapper());
        Assert.assertEquals("The second connection must get a new processor", 1, created.size());
        Assert.assertSame(wrapper2, created.get(0).getLastWrapper());
    }


    @Test
    public void testOpenSocketsIncludesSocketBeingProcessed() throws Exception {
        TesterProtocol protocol = new TesterProtocol(false);
        final AbstractProtocol.ConnectionHandler<NioChannel> handler =
                new AbstractProtocol.ConnectionHandler<>(protocol);
        final TesterSocketWrapper wrapper = new TesterSocketWrapper(protocol.getTesterEndpoint());
        final boolean[] seen = new boolean[1];
        TesterCountingProcessor processor = new TesterCountingProcessor(SocketState.LONG);
        processor.setDuringProcess(new Runnable() {
            @Override
            public void run() {
                seen[0] = handler.getOpenSockets().contains(wrapper.getSocket());
            }
        });
        protocol.setHttp11Processor(processor);

        Assert.assertTrue(handler.getOpenSockets().isEmpty());
        Assert.assertEquals(SocketState.LONG, handler.process(wrapper, SocketEvent.OPEN_READ));
        Assert.assertTrue("A socket must be an open socket while it is being processed", seen[0]);
        Assert.assertTrue(handler.getOpenSockets().contains(wrapper.getSocket()));

        processor.setNextState(SocketState.CLOSED);
        processor.setDuringProcess(null);
        Assert.assertEquals(SocketState.CLOSED, handler.process(wrapper, SocketEvent.OPEN_READ));
        Assert.assertTrue(handler.getOpenSockets().isEmpty());
    }


    @Test
    public void testProcessorStaysAssociatedAcrossLongState() throws Exception {
        TesterProtocol protocol = new TesterProtocol(false);
        AbstractProtocol.ConnectionHandler<NioChannel> handler =
                new AbstractProtocol.ConnectionHandler<>(protocol);
        TesterSocketWrapper wrapper = new TesterSocketWrapper(protocol.getTesterEndpoint());
        TesterCountingProcessor processor = new TesterCountingProcessor(SocketState.LONG);
        protocol.setHttp11Processor(processor);

        Assert.assertEquals(SocketState.LONG, handler.process(wrapper, SocketEvent.OPEN_READ));
        // A no-op timeout (the processor is not async) must not drop the processor
        Assert.assertEquals(SocketState.OPEN, handler.process(wrapper, SocketEvent.TIMEOUT));
        Assert.assertEquals(1, processor.getProcessCount());
        // The next event is handled by the same processor (createProcessor()
        // would throw if a new one were needed)
        processor.setNextState(SocketState.OPEN);
        Assert.assertEquals(SocketState.OPEN, handler.process(wrapper, SocketEvent.OPEN_READ));
        Assert.assertEquals(2, processor.getProcessCount());
        Assert.assertEquals(1, processor.getRecycleCount());
    }


    @Test
    public void testReleaseRecyclesProcessorThatIsNotInUse() throws Exception {
        TesterProtocol protocol = new TesterProtocol(false);
        AbstractProtocol.ConnectionHandler<NioChannel> handler =
                new AbstractProtocol.ConnectionHandler<>(protocol);
        TesterSocketWrapper wrapper = new TesterSocketWrapper(protocol.getTesterEndpoint());
        TesterCountingProcessor processor = new TesterCountingProcessor(SocketState.LONG);
        protocol.setHttp11Processor(processor);

        Assert.assertEquals(SocketState.LONG, handler.process(wrapper, SocketEvent.OPEN_READ));
        handler.release(wrapper);
        Assert.assertEquals(1, processor.getRecycleCount());
        Assert.assertTrue(handler.getOpenSockets().isEmpty());
        // Releasing again finds nothing to release
        handler.release(wrapper);
        Assert.assertEquals(1, processor.getRecycleCount());
    }


    private void doTestLeftoverInputNotMixedUp(boolean useUpgradeToken) throws Exception {
        // Both payloads must be the same length for the overwrite performed by
        // the 'other connection' to fully cover the leftover bytes.
        Assert.assertEquals("Test payloads must be the same length",
                PIPELINED_BY_THIS_CLIENT.length, PARSED_BY_ANOTHER_CONNECTION.length);

        TesterProtocol protocol = new TesterProtocol(useUpgradeToken);
        AbstractProtocol.ConnectionHandler<NioChannel> handler =
                new AbstractProtocol.ConnectionHandler<>(protocol);

        // The connection that is being upgraded.
        TesterSocketWrapper wrapper = new TesterSocketWrapper(protocol.getTesterEndpoint());
        // A second, unrelated connection that will be served by the recycled
        // HTTP/1.1 processor once it has been returned to the shared pool.
        TesterSocketWrapper otherWrapper = new TesterSocketWrapper(protocol.getTesterEndpoint());

        // No processor is associated with the connection yet, so the connection
        // handler will obtain this one from the protocol and associate it with
        // the connection.
        TesterHttp11Processor http11Processor = new TesterHttp11Processor(useUpgradeToken);
        protocol.setHttp11Processor(http11Processor);

        // Once the HTTP/1.1 processor has been released, hand it to the second
        // connection via the handler (i.e. out of the shared pool of recycled
        // processors) and let that connection parse a request into it. In the
        // real server this happens on another thread; here it is driven from the
        // factory method the connection handler calls between release() and the
        // (pre-fix) unRead(), so the race is reproduced deterministically.
        protocol.setConcurrentConnection(handler, otherWrapper);

        SocketState state = handler.process(wrapper, SocketEvent.OPEN_READ);

        Assert.assertEquals(SocketState.UPGRADED, state);

        // The exploit primitive: the released HTTP/1.1 processor really is
        // handed out again from the shared pool, so its input buffer is not
        // this connection's to rely on any more.
        Assert.assertSame("The released HTTP/1.1 processor should have been taken" +
                " from the shared pool to serve the second connection",
                otherWrapper, http11Processor.getLastWrapper());
        Assert.assertArrayEquals("The second connection should have overwritten the" +
                " recycled processor's input buffer",
                PARSED_BY_ANOTHER_CONNECTION, http11Processor.getLeftoverRegion());

        // The upgraded connection must see the bytes *this* client pipelined,
        // not the request the other connection parsed into the recycled buffer.
        Assert.assertArrayEquals("Leftover input was read out of the HTTP/1.1" +
                " processor after it had been released to the shared pool, so this" +
                " connection was handed another connection's request bytes" +
                " (CVE-2021-25122)",
                PIPELINED_BY_THIS_CLIENT, readAllBufferedInput(wrapper));
    }


    private static byte[] readAllBufferedInput(SocketWrapperBase<?> wrapper) {
        SocketBufferHandler bufferHandler = wrapper.getSocketBufferHandler();
        bufferHandler.configureReadBufferForRead();
        ByteBuffer readBuffer = bufferHandler.getReadBuffer();
        byte[] result = new byte[readBuffer.remaining()];
        readBuffer.get(result);
        return result;
    }


    /**
     * Stands in for {@code Http11Processor}. The key behaviour it reproduces is
     * that {@link #getLeftoverInput()} returns a view of - rather than a copy of
     * - its own internal buffer, and that {@link #recycle()} does not clear that
     * buffer.
     */
    private static class TesterHttp11Processor implements Processor {

        private final boolean useUpgradeToken;
        private final byte[] inputBuffer =
                new byte[LEFTOVER_OFFSET + PIPELINED_BY_THIS_CLIENT.length];
        private boolean upgradeRequested = true;
        private SocketWrapperBase<?> lastWrapper = null;

        TesterHttp11Processor(boolean useUpgradeToken) {
            this.useUpgradeToken = useUpgradeToken;
            System.arraycopy(PIPELINED_BY_THIS_CLIENT, 0, inputBuffer, LEFTOVER_OFFSET,
                    PIPELINED_BY_THIS_CLIENT.length);
        }

        /**
         * Simulates this recycled processor being used to parse a request that
         * arrived on a different connection, re-using the same input buffer.
         */
        void parseRequestFromAnotherConnection() {
            System.arraycopy(PARSED_BY_ANOTHER_CONNECTION, 0, inputBuffer, LEFTOVER_OFFSET,
                    PARSED_BY_ANOTHER_CONNECTION.length);
        }

        /**
         * @return the connection this processor was last used to serve
         */
        SocketWrapperBase<?> getLastWrapper() {
            return lastWrapper;
        }

        byte[] getLeftoverRegion() {
            byte[] result = new byte[PIPELINED_BY_THIS_CLIENT.length];
            System.arraycopy(inputBuffer, LEFTOVER_OFFSET, result, 0, result.length);
            return result;
        }

        @Override
        public SocketState process(SocketWrapperBase<?> socketWrapper, SocketEvent status) {
            lastWrapper = socketWrapper;
            if (upgradeRequested) {
                upgradeRequested = false;
                return SocketState.UPGRADING;
            }
            // Serving the second connection out of the shared pool.
            parseRequestFromAnotherConnection();
            return SocketState.CLOSED;
        }

        @Override
        public UpgradeToken getUpgradeToken() {
            if (useUpgradeToken) {
                return new UpgradeToken(new TesterUpgradeHandler(), null, null);
            }
            return null;
        }

        @Override
        public ByteBuffer getLeftoverInput() {
            // As per Http11InputBuffer.getLeftover() this wraps, and does not
            // copy, the internal buffer.
            return ByteBuffer.wrap(inputBuffer, LEFTOVER_OFFSET, PIPELINED_BY_THIS_CLIENT.length);
        }

        @Override
        public void recycle() {
            // As per Http11Processor, recycling does not clear the input buffer.
        }

        @Override
        public boolean isUpgrade() {
            // Must be false so that release() returns this processor to the
            // pool of recycled processors, as it does for Http11Processor.
            return false;
        }

        @Override
        public boolean isAsync() {
            return false;
        }

        @Override
        public void timeoutAsync(long now) {
            // NO-OP
        }

        @Override
        public Request getRequest() {
            return null;
        }

        @Override
        public void setSslSupport(SSLSupport sslSupport) {
            // NO-OP
        }

        @Override
        public void pause() {
            // NO-OP
        }

        @Override
        public boolean checkAsyncTimeoutGeneration() {
            return false;
        }
    }


    /**
     * Stands in for {@code Http11Processor} in the CVE-2021-43980 tests. It
     * counts how often it is used and recycled, and can run an action (standing
     * in for another thread) while it is processing.
     */
    private static class TesterCountingProcessor implements Processor {

        private SocketState nextState;
        private Runnable duringProcess;
        private int processCount = 0;
        private int recycleCount = 0;
        private SocketWrapperBase<?> lastWrapper = null;

        TesterCountingProcessor(SocketState nextState) {
            this.nextState = nextState;
        }

        void setNextState(SocketState nextState) {
            this.nextState = nextState;
        }

        void setDuringProcess(Runnable duringProcess) {
            this.duringProcess = duringProcess;
        }

        int getProcessCount() {
            return processCount;
        }

        int getRecycleCount() {
            return recycleCount;
        }

        SocketWrapperBase<?> getLastWrapper() {
            return lastWrapper;
        }

        @Override
        public SocketState process(SocketWrapperBase<?> socketWrapper, SocketEvent status) {
            processCount++;
            lastWrapper = socketWrapper;
            if (duringProcess != null) {
                duringProcess.run();
            }
            return nextState;
        }

        @Override
        public UpgradeToken getUpgradeToken() {
            return null;
        }

        @Override
        public ByteBuffer getLeftoverInput() {
            return null;
        }

        @Override
        public void recycle() {
            recycleCount++;
        }

        @Override
        public boolean isUpgrade() {
            return false;
        }

        @Override
        public boolean isAsync() {
            return false;
        }

        @Override
        public void timeoutAsync(long now) {
            // NO-OP
        }

        @Override
        public Request getRequest() {
            return null;
        }

        @Override
        public void setSslSupport(SSLSupport sslSupport) {
            // NO-OP
        }

        @Override
        public void pause() {
            // NO-OP
        }

        @Override
        public boolean checkAsyncTimeoutGeneration() {
            return false;
        }
    }


    /**
     * Stands in for the processor created for the new protocol once the upgrade
     * has taken place. Implements {@link WebConnection} because the upgrade
     * token code path casts the new processor to it.
     */
    private static class TesterUpgradedProcessor implements Processor, WebConnection {

        @Override
        public SocketState process(SocketWrapperBase<?> socketWrapper, SocketEvent status) {
            return SocketState.UPGRADED;
        }

        @Override
        public UpgradeToken getUpgradeToken() {
            throw new IllegalStateException();
        }

        @Override
        public ByteBuffer getLeftoverInput() {
            throw new IllegalStateException();
        }

        @Override
        public boolean isUpgrade() {
            return true;
        }

        @Override
        public boolean isAsync() {
            return false;
        }

        @Override
        public void timeoutAsync(long now) {
            // NO-OP
        }

        @Override
        public Request getRequest() {
            return null;
        }

        @Override
        public void recycle() {
            // NO-OP
        }

        @Override
        public void setSslSupport(SSLSupport sslSupport) {
            // NO-OP
        }

        @Override
        public void pause() {
            // NO-OP
        }

        @Override
        public boolean checkAsyncTimeoutGeneration() {
            return false;
        }

        @Override
        public ServletInputStream getInputStream() {
            return null;
        }

        @Override
        public ServletOutputStream getOutputStream() {
            return null;
        }

        @Override
        public void close() {
            // NO-OP
        }
    }


    private static class TesterUpgradeHandler implements HttpUpgradeHandler {

        @Override
        public void init(WebConnection connection) {
            // NO-OP
        }

        @Override
        public void destroy() {
            // NO-OP
        }
    }


    /**
     * Minimal {@link AbstractProtocol} that lets the test control the upgrade
     * processor factory methods. Both of those factory methods are called by the
     * connection handler after the HTTP/1.1 processor has been released, which
     * is where the second connection is driven from.
     */
    private static class TesterProtocol extends AbstractProtocol<NioChannel> {

        private static final Log log = LogFactory.getLog(TesterProtocol.class);

        private final boolean useUpgradeToken;
        private final NioEndpoint testerEndpoint;
        private Processor http11Processor;
        private Supplier<Processor> processorFactory;
        private AbstractProtocol.ConnectionHandler<NioChannel> handler;
        private SocketWrapperBase<NioChannel> otherWrapper;
        private boolean concurrentConnectionServed = false;

        TesterProtocol(boolean useUpgradeToken) {
            this(useUpgradeToken, new NioEndpoint());
        }

        private TesterProtocol(boolean useUpgradeToken, NioEndpoint endpoint) {
            super(endpoint);
            this.useUpgradeToken = useUpgradeToken;
            this.testerEndpoint = endpoint;
        }

        NioEndpoint getTesterEndpoint() {
            return testerEndpoint;
        }

        /**
         * Sets the HTTP/1.1 processor that the connection handler is given the
         * first time it needs to create a processor. Any subsequent connection
         * must be served by a processor taken from the shared pool of recycled
         * processors.
         */
        void setHttp11Processor(Processor http11Processor) {
            this.http11Processor = http11Processor;
        }

        /**
         * Sets the factory used for processors once the one given to
         * {@link #setHttp11Processor(Processor)} has been used.
         */
        void setProcessorFactory(Supplier<Processor> processorFactory) {
            this.processorFactory = processorFactory;
        }

        void setConcurrentConnection(AbstractProtocol.ConnectionHandler<NioChannel> handler,
                SocketWrapperBase<NioChannel> otherWrapper) {
            this.handler = handler;
            this.otherWrapper = otherWrapper;
        }

        /**
         * Serves an unrelated connection through the connection handler. The
         * handler will take the just released HTTP/1.1 processor from the shared
         * pool of recycled processors and parse a request into its input buffer.
         */
        private void serveConcurrentConnection() {
            if (handler == null || concurrentConnectionServed) {
                return;
            }
            concurrentConnectionServed = true;
            handler.process(otherWrapper, SocketEvent.OPEN_READ);
        }

        @Override
        protected UpgradeProtocol getUpgradeProtocol(String name) {
            if (useUpgradeToken || !"h2c".equals(name)) {
                return null;
            }
            return new TesterUpgradeProtocol();
        }

        @Override
        protected Processor createUpgradeProcessor(SocketWrapperBase<?> socket,
                UpgradeToken upgradeToken) {
            serveConcurrentConnection();
            return new TesterUpgradedProcessor();
        }

        @Override
        protected Processor createProcessor() {
            if (http11Processor == null && processorFactory != null) {
                return processorFactory.get();
            }
            if (http11Processor == null) {
                throw new IllegalStateException("A new processor should not be required");
            }
            Processor result = http11Processor;
            http11Processor = null;
            return result;
        }

        @Override
        protected UpgradeProtocol getNegotiatedProtocol(String name) {
            return null;
        }

        @Override
        protected Log getLog() {
            return log;
        }

        @Override
        protected String getNamePrefix() {
            return "tester";
        }

        @Override
        protected String getProtocolName() {
            return "Tester";
        }

        @Override
        public void addSslHostConfig(SSLHostConfig sslHostConfig) {
            // NO-OP
        }

        @Override
        public SSLHostConfig[] findSslHostConfigs() {
            return new SSLHostConfig[0];
        }

        @Override
        public void addUpgradeProtocol(UpgradeProtocol upgradeProtocol) {
            // NO-OP
        }

        @Override
        public UpgradeProtocol[] findUpgradeProtocols() {
            return new UpgradeProtocol[0];
        }


        private class TesterUpgradeProtocol implements UpgradeProtocol {

            @Override
            public String getHttpUpgradeName(boolean isSSLEnabled) {
                return "h2c";
            }

            @Override
            public byte[] getAlpnIdentifier() {
                return null;
            }

            @Override
            public String getAlpnName() {
                return null;
            }

            @Override
            public Processor getProcessor(SocketWrapperBase<?> socketWrapper, Adapter adapter) {
                serveConcurrentConnection();
                return new TesterUpgradedProcessor();
            }

            @Override
            public InternalHttpUpgradeHandler getInternalUpgradeHandler(
                    SocketWrapperBase<?> socketWrapper, Adapter adapter, Request request) {
                return null;
            }

            @Override
            public boolean accept(Request request) {
                return false;
            }
        }
    }


    /**
     * Minimal {@link NioChannel} that is not backed by a real network
     * connection. Each instance is distinct so that it can be used as the key
     * the connection handler uses to associate a processor with a connection.
     */
    private static class TesterNioChannel extends NioChannel {

        TesterNioChannel() {
            super(null, new SocketBufferHandler(0, 0, false));
        }

        @Override
        public String toString() {
            return "TesterNioChannel@" + Integer.toHexString(System.identityHashCode(this));
        }
    }


    /**
     * Minimal {@link SocketWrapperBase} that provides a real
     * {@link SocketBufferHandler} so that {@code unRead()} behaves as it does on
     * a live connection.
     */
    private static class TesterSocketWrapper extends SocketWrapperBase<NioChannel> {

        TesterSocketWrapper(NioEndpoint endpoint) {
            super(new TesterNioChannel(), endpoint);
            socketBufferHandler = new SocketBufferHandler(1024, 1024, false);
        }

        @Override
        protected void populateRemoteHost() {
            // NO-OP
        }

        @Override
        protected void populateRemoteAddr() {
            // NO-OP
        }

        @Override
        protected void populateRemotePort() {
            // NO-OP
        }

        @Override
        protected void populateLocalName() {
            // NO-OP
        }

        @Override
        protected void populateLocalAddr() {
            // NO-OP
        }

        @Override
        protected void populateLocalPort() {
            // NO-OP
        }

        @Override
        public int read(boolean block, byte[] b, int off, int len) throws IOException {
            return populateReadBuffer(b, off, len);
        }

        @Override
        public int read(boolean block, ByteBuffer to) throws IOException {
            return populateReadBuffer(to);
        }

        @Override
        public boolean isReadyForRead() throws IOException {
            return !socketBufferHandler.isReadBufferEmpty();
        }

        @Override
        public void setAppReadBufHandler(ApplicationBufferHandler handler) {
            // NO-OP
        }

        @Override
        protected void doClose() {
            // NO-OP
        }

        @Override
        protected void doWrite(boolean block, ByteBuffer from) throws IOException {
            // Discard
            from.position(from.limit());
        }

        @Override
        public void registerReadInterest() {
            // NO-OP
        }

        @Override
        public void registerWriteInterest() {
            // NO-OP
        }

        @Override
        public SendfileDataBase createSendfileData(String filename, long pos, long length) {
            return null;
        }

        @Override
        public SendfileState processSendfile(SendfileDataBase sendfileData) {
            return SendfileState.DONE;
        }

        @Override
        public void doClientAuth(SSLSupport sslSupport) throws IOException {
            // NO-OP
        }

        @Override
        public SSLSupport getSslSupport(String clientCertProvider) {
            return null;
        }

        @Override
        protected <A> OperationState<A> newOperationState(boolean read, ByteBuffer[] buffers,
                int offset, int length, BlockingMode block, long timeout, TimeUnit unit,
                A attachment, CompletionCheck check, CompletionHandler<Long, ? super A> handler,
                Semaphore semaphore, VectoredIOCompletionHandler<A> completion) {
            throw new UnsupportedOperationException();
        }
    }
}
