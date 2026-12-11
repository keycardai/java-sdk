package ai.keycard.oauth.conformance;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.Channels;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CountDownLatch;

/**
 * A Keycard agent stand-in on a real Unix socket. It records each request and answers with the
 * scripted raw response bytes, so a test controls the HTTP framing as well as the body.
 */
final class FakeAgent implements AutoCloseable {

    /** One request as it arrived: the request line, headers keyed by lowercase name, the body. */
    record Request(String requestLine, Map<String, String> headers, String body) {}

    private final Path socket;
    private final ServerSocketChannel server;
    private final List<Request> requests = Collections.synchronizedList(new ArrayList<>());
    private volatile byte[] reply;
    private volatile boolean hang;
    private final CountDownLatch received = new CountDownLatch(1);

    /** Binds {@code socket}, creating its parent directories, and answers with {@code token}. */
    FakeAgent(Path socket) throws IOException {
        this.socket = socket;
        Files.createDirectories(socket.getParent());
        this.server = ServerSocketChannel.open(StandardProtocolFamily.UNIX);
        server.bind(UnixDomainSocketAddress.of(socket));
        replyJson(200, "{\"token\": \"agent-token\"}");
        Thread thread = new Thread(this::serve, "fake-agent");
        thread.setDaemon(true);
        thread.start();
    }

    Path socket() {
        return socket;
    }

    List<Request> requests() {
        return List.copyOf(requests);
    }

    /** Answers every later request with this status and JSON body. */
    void replyJson(int status, String json) {
        reply(status, json.getBytes(StandardCharsets.UTF_8));
    }

    /** Answers every later request with this status and raw body bytes. */
    void reply(int status, byte[] body) {
        byte[] head = ("HTTP/1.1 " + status + " X\r\nContent-Type: application/json\r\nContent-Length: " + body.length
                        + "\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1);
        byte[] raw = new byte[head.length + body.length];
        System.arraycopy(head, 0, raw, 0, head.length);
        System.arraycopy(body, 0, raw, head.length, body.length);
        this.reply = raw;
    }

    /** Answers every later request with these exact bytes. */
    void replyRaw(byte[] raw) {
        this.reply = raw;
    }

    /** Reads every later request and never answers. */
    void hang() {
        this.hang = true;
    }

    /** Waits until the first request has arrived. */
    void awaitRequest() throws InterruptedException {
        received.await();
    }

    private void serve() {
        while (server.isOpen()) {
            try (SocketChannel channel = server.accept()) {
                InputStream in = Channels.newInputStream(channel);
                requests.add(readRequest(in));
                received.countDown();
                if (hang) {
                    // Hold the connection open until the client gives up.
                    while (in.read() >= 0) {}
                    continue;
                }
                ByteBuffer out = ByteBuffer.wrap(reply);
                while (out.hasRemaining()) {
                    channel.write(out);
                }
            } catch (IOException e) {
                // The client closed early, or the server is closing.
            }
        }
    }

    private static Request readRequest(InputStream in) throws IOException {
        List<String> lines = new ArrayList<>();
        ByteArrayOutputStream line = new ByteArrayOutputStream();
        while (true) {
            int b = in.read();
            if (b < 0) {
                throw new IOException("closed before the request ended");
            }
            if (b != '\n') {
                line.write(b);
                continue;
            }
            String text = line.toString(StandardCharsets.UTF_8);
            line.reset();
            if (text.endsWith("\r")) {
                text = text.substring(0, text.length() - 1);
            }
            if (text.isEmpty()) {
                break;
            }
            lines.add(text);
        }
        Map<String, String> headers = new LinkedHashMap<>();
        for (String header : lines.subList(1, lines.size())) {
            int colon = header.indexOf(':');
            headers.put(
                    header.substring(0, colon).trim().toLowerCase(Locale.ROOT),
                    header.substring(colon + 1).trim());
        }
        int length = Integer.parseInt(headers.getOrDefault("content-length", "0"));
        byte[] body = in.readNBytes(length);
        return new Request(lines.get(0), headers, new String(body, StandardCharsets.UTF_8));
    }

    @Override
    public void close() throws IOException {
        server.close();
        Files.deleteIfExists(socket);
    }
}
