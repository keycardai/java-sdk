package ai.keycard.oauth.conformance;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * An HTTP/1.1 server on a plain socket. It records each request head as the bytes arrived, so a
 * test sees the request target the JDK client wrote. It answers the path {@code /start} with a 302 whose
 * {@code Location} is written byte for byte, and any other request with 200.
 */
final class RawHttpServer implements AutoCloseable {

    /** One request head: the request line and the header lines, without the line ends. */
    record Head(String requestLine, List<String> headerLines) {

        /** The request target from the request line. */
        String target() {
            return requestLine.split(" ", 3)[1];
        }

        /** Whether a header line has this name, compared without regard to case. */
        boolean hasHeader(String name) {
            return headerLines.stream().anyMatch(line -> line.regionMatches(true, 0, name + ":", 0, name.length() + 1));
        }
    }

    private final ServerSocket socket;
    private final String location;
    private final List<Head> heads = Collections.synchronizedList(new ArrayList<>());

    /**
     * Starts a server on a loopback port. {@code location} is sent as ISO-8859-1 bytes, with
     * {@code {P}} replaced by the port.
     */
    RawHttpServer(String location) throws IOException {
        this.socket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        this.location = location.replace("{P}", Integer.toString(socket.getLocalPort()));
        Thread thread = new Thread(this::serve, "raw-http-server");
        thread.setDaemon(true);
        thread.start();
    }

    /** {@code http://127.0.0.1:<port>}. */
    String origin() {
        return "http://127.0.0.1:" + socket.getLocalPort();
    }

    int port() {
        return socket.getLocalPort();
    }

    /** The request heads received, in order. */
    List<Head> heads() {
        synchronized (heads) {
            return List.copyOf(heads);
        }
    }

    @Override
    public void close() throws IOException {
        socket.close();
    }

    private void serve() {
        while (!socket.isClosed()) {
            try (Socket connection = socket.accept()) {
                Head head = readHead(connection.getInputStream());
                if (head == null) {
                    continue;
                }
                heads.add(head);
                String response = head.target().split("\\?", 2)[0].equals("/start")
                        ? "HTTP/1.1 302 Found\r\nLocation: " + location
                                + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        : "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                OutputStream out = connection.getOutputStream();
                out.write(response.getBytes(StandardCharsets.ISO_8859_1));
                out.flush();
            } catch (IOException e) {
                // The socket closed, or a client went away mid-request.
            }
        }
    }

    private static Head readHead(InputStream in) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        int matched = 0;
        int b;
        while (matched < 4 && (b = in.read()) >= 0) {
            bytes.write(b);
            matched = (b == '\r' || b == '\n') && "\r\n\r\n".charAt(matched) == b ? matched + 1 : 0;
        }
        if (matched < 4) {
            return null;
        }
        List<String> lines = new ArrayList<>(
                List.of(bytes.toString(StandardCharsets.ISO_8859_1).strip().split("\r\n")));
        String requestLine = lines.remove(0);
        return new Head(requestLine, List.copyOf(lines));
    }
}
