package ai.keycard.oauth.conformance;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * A stand-in for the Fly Machines API on a Unix socket: records each HTTP/1.1 request and answers
 * with a canned raw response, holds the connection open without answering, or accepts and never
 * reads.
 */
final class FlyApiStub implements AutoCloseable {

    /** One recorded request. */
    record Request(String requestLine, List<String> headers, String body) {

        String header(String name) {
            String prefix = name.toLowerCase(Locale.ROOT) + ":";
            return headers.stream()
                    .filter(h -> h.toLowerCase(Locale.ROOT).startsWith(prefix))
                    .map(h -> h.substring(prefix.length()).trim())
                    .findFirst()
                    .orElse(null);
        }
    }

    private final Path socket;
    private final ServerSocketChannel server;
    private final Thread thread;
    private final List<Request> requests = new CopyOnWriteArrayList<>();
    private final List<SocketChannel> held = new CopyOnWriteArrayList<>();
    private final boolean reads;
    private volatile String response;

    private FlyApiStub(Path socket, String response, boolean reads) throws IOException {
        this.socket = socket;
        this.response = response;
        this.reads = reads;
        this.server = ServerSocketChannel.open(StandardProtocolFamily.UNIX);
        server.bind(UnixDomainSocketAddress.of(socket));
        this.thread = new Thread(this::serve, "fly-api-stub");
        thread.setDaemon(true);
        thread.start();
    }

    /**
     * Starts a stub answering every request with {@code response}, or holding the connection
     * without an answer when {@code response} is null.
     */
    static FlyApiStub start(Path socket, String response) {
        try {
            return new FlyApiStub(socket, response, true);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** Starts a stub that accepts every connection and holds it open without reading from it. */
    static FlyApiStub deaf(Path socket) {
        try {
            return new FlyApiStub(socket, null, false);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** An HTTP/1.1 response with a Content-Length body. */
    static String http(int status, String body) {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        return "HTTP/1.1 " + status + " Status\r\nContent-Type: text/plain\r\nContent-Length: " + bytes.length
                + "\r\nConnection: close\r\n\r\n" + body;
    }

    Path socket() {
        return socket;
    }

    List<Request> requests() {
        return requests;
    }

    private void serve() {
        while (server.isOpen()) {
            if (!reads) {
                try {
                    held.add(server.accept());
                } catch (IOException e) {
                    return;
                }
                continue;
            }
            try (SocketChannel client = server.accept()) {
                requests.add(read(client));
                String answer = response;
                if (answer == null) {
                    Thread.sleep(2_000);
                    continue;
                }
                ByteBuffer out = ByteBuffer.wrap(answer.getBytes(StandardCharsets.UTF_8));
                while (out.hasRemaining()) {
                    client.write(out);
                }
            } catch (ClosedChannelException e) {
                return;
            } catch (IOException e) {
                // A client that hung up early; keep serving.
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    private static Request read(SocketChannel client) throws IOException {
        ByteArrayOutputStream raw = new ByteArrayOutputStream();
        ByteBuffer buffer = ByteBuffer.allocate(4096);
        while (true) {
            String text = raw.toString(StandardCharsets.UTF_8);
            int split = text.indexOf("\r\n\r\n");
            if (split >= 0) {
                String[] lines = text.substring(0, split).split("\r\n");
                List<String> headers = List.of(lines).subList(1, lines.length);
                int length = headers.stream()
                        .filter(h -> h.toLowerCase(Locale.ROOT).startsWith("content-length:"))
                        .map(h -> Integer.parseInt(
                                h.substring("content-length:".length()).trim()))
                        .findFirst()
                        .orElse(0);
                String body = text.substring(split + 4);
                if (body.getBytes(StandardCharsets.UTF_8).length >= length) {
                    return new Request(lines[0], headers, body);
                }
            }
            buffer.clear();
            if (client.read(buffer) < 0) {
                throw new IOException("client closed before a full request");
            }
            raw.write(buffer.array(), 0, buffer.position());
        }
    }

    @Override
    public void close() {
        try {
            server.close();
            for (SocketChannel client : held) {
                client.close();
            }
            Files.deleteIfExists(socket);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        thread.interrupt();
    }
}
