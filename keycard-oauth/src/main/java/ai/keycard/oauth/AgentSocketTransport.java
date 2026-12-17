package ai.keycard.oauth;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.Channels;
import java.nio.channels.ClosedByInterruptException;
import java.nio.channels.SocketChannel;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;

/**
 * Sends one HTTP/1.1 request over the Keycard agent's Unix socket, one request per connection.
 * {@link java.net.http.HttpClient} cannot dial a Unix socket, so this frames HTTP itself.
 *
 * <p>It sets no timeout on the channel: a request can wait on a human approving a prompt, and the
 * caller stops it by interrupting the thread. A {@link SocketChannel} is interruptible, so the
 * interrupt closes the connection and surfaces as a {@link NetworkException} whose cause is a
 * {@link ClosedByInterruptException}, with the interrupt flag left set.
 *
 * <p>A 2xx body is read up to the request's limit, and one longer is a {@link
 * ResponseBodyTooLargeException}. Any other body is read up to {@link #MAX_ERROR_BODY_BYTES} and
 * the rest is dropped, since only an error's code and message are read from it.
 */
final class AgentSocketTransport implements KeycardHttpTransport {

    /** The most of a non-2xx body read, per the spec's Wire protocol: 64 KiB. */
    static final int MAX_ERROR_BODY_BYTES = 64 * 1024;

    /** The most of a response's status line and headers read before giving up. */
    private static final int MAX_HEAD_BYTES = 64 * 1024;

    /** Headers this transport writes itself, so a request's own copy is not sent twice. */
    private static final Set<String> FRAMING_HEADERS =
            Set.of("host", "content-length", "connection", "transfer-encoding");

    private final Path socket;

    AgentSocketTransport(Path socket) {
        this.socket = socket;
    }

    @Override
    public TransportResponse send(TransportRequest request) {
        return sendWithLimit(request, MAX_RESPONSE_BODY_BYTES);
    }

    @Override
    public TransportResponse sendWithLimit(TransportRequest request, int maxResponseBodyBytes) {
        return sendWithLimit(request, maxResponseBodyBytes, response -> {});
    }

    @Override
    public TransportResponse sendWithLimit(
            TransportRequest request, int maxResponseBodyBytes, Consumer<TransportResponse> inspectResponse) {
        boolean connected = false;
        try (SocketChannel channel = SocketChannel.open(StandardProtocolFamily.UNIX)) {
            channel.connect(UnixDomainSocketAddress.of(socket));
            connected = true;
            write(channel, request);
            return read(
                    new BufferedInputStream(Channels.newInputStream(channel)), maxResponseBodyBytes, inspectResponse);
        } catch (ClosedByInterruptException e) {
            throw new NetworkException("request to socket " + socket + " was interrupted", e);
        } catch (IOException e) {
            if (!connected) {
                throw new ConnectFailure(e);
            }
            throw new NetworkException(e.getMessage(), e);
        }
    }

    static final class ConnectFailure extends NetworkException {

        private static final long serialVersionUID = 1L;

        ConnectFailure(IOException cause) {
            super(cause.getMessage(), cause);
        }
    }

    private static void write(SocketChannel channel, TransportRequest request) throws IOException {
        byte[] body = request.body() == null ? new byte[0] : request.body().getBytes(StandardCharsets.UTF_8);
        String target = request.uri().getRawPath();
        if (target == null || target.isEmpty()) {
            target = "/";
        }
        if (request.uri().getRawQuery() != null) {
            target += "?" + request.uri().getRawQuery();
        }
        StringBuilder head = new StringBuilder()
                .append(request.method())
                .append(' ')
                .append(target)
                .append(" HTTP/1.1\r\nHost: ")
                .append(request.uri().getHost())
                .append("\r\n");
        for (Map.Entry<String, String> header : request.headers().entrySet()) {
            if (FRAMING_HEADERS.contains(header.getKey().toLowerCase(Locale.ROOT))) {
                continue;
            }
            requireNoLineBreak(header.getKey());
            requireNoLineBreak(header.getValue());
            head.append(header.getKey()).append(": ").append(header.getValue()).append("\r\n");
        }
        head.append("Content-Length: ").append(body.length).append("\r\nConnection: close\r\n\r\n");
        ByteBuffer out = ByteBuffer.wrap(concat(head.toString().getBytes(StandardCharsets.UTF_8), body));
        while (out.hasRemaining()) {
            channel.write(out);
        }
    }

    private static void requireNoLineBreak(String value) {
        if (value.indexOf('\r') >= 0 || value.indexOf('\n') >= 0) {
            throw new ConfigurationException("a header name or value contains a line break");
        }
    }

    private static TransportResponse read(
            InputStream in, int maxResponseBodyBytes, Consumer<TransportResponse> inspectResponse) throws IOException {
        int status;
        Map<String, List<String>> headers;
        do {
            List<String> lines = readHead(in);
            status = parseStatus(lines.get(0));
            headers = parseHeaders(lines.subList(1, lines.size()));
            // 101 switches protocols, which this request never asks for, so only 100 to 199
            // other than it are interim responses to skip.
        } while (status >= 100 && status < 200 && status != 101);

        inspectResponse.accept(new TransportResponse(status, headers, ""));
        boolean success = status >= 200 && status <= 299;
        int limit = success ? maxResponseBodyBytes : MAX_ERROR_BODY_BYTES;
        byte[] body = readBody(in, headers, limit, success, status);
        if (!success) {
            return new TransportResponse(status, headers, new String(body, StandardCharsets.UTF_8));
        }
        try {
            String text = StandardCharsets.UTF_8
                    .newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(body))
                    .toString();
            return new TransportResponse(status, headers, text);
        } catch (CharacterCodingException e) {
            // Decoding with replacement characters would hand back a different token than the
            // agent sent.
            throw new AgentResponseException("IssueToken response is not valid UTF-8", e);
        }
    }

    private static List<String> readHead(InputStream in) throws IOException {
        List<String> lines = new ArrayList<>();
        ByteArrayOutputStream line = new ByteArrayOutputStream();
        int total = 0;
        while (true) {
            int b = in.read();
            if (b < 0) {
                throw new EOFException("connection closed before the response headers ended");
            }
            if (++total > MAX_HEAD_BYTES) {
                throw new IOException("response headers exceed " + MAX_HEAD_BYTES + " bytes");
            }
            if (b != '\n') {
                line.write(b);
                continue;
            }
            byte[] bytes = line.toByteArray();
            int length = bytes.length > 0 && bytes[bytes.length - 1] == '\r' ? bytes.length - 1 : bytes.length;
            if (length == 0) {
                if (lines.isEmpty()) {
                    throw new IOException("response has no status line");
                }
                return lines;
            }
            lines.add(new String(bytes, 0, length, StandardCharsets.ISO_8859_1));
            line.reset();
        }
    }

    private static int parseStatus(String statusLine) throws IOException {
        String[] parts = statusLine.split(" ", 3);
        if (parts.length < 2 || !parts[0].startsWith("HTTP/1.") || parts[1].length() != 3) {
            throw new IOException("malformed status line");
        }
        try {
            return Integer.parseInt(parts[1]);
        } catch (NumberFormatException e) {
            throw new IOException("malformed status line", e);
        }
    }

    private static Map<String, List<String>> parseHeaders(List<String> lines) throws IOException {
        Map<String, List<String>> headers = new LinkedHashMap<>();
        for (String line : lines) {
            int colon = line.indexOf(':');
            if (colon <= 0) {
                throw new IOException("malformed header line");
            }
            String name = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
            headers.computeIfAbsent(name, k -> new ArrayList<>())
                    .add(line.substring(colon + 1).trim());
        }
        return headers;
    }

    private static byte[] readBody(
            InputStream in, Map<String, List<String>> headers, int limit, boolean refuseOverflow, int status)
            throws IOException {
        BoundedBuffer body = new BoundedBuffer(limit, refuseOverflow, status);
        List<String> encodings = headers.getOrDefault("transfer-encoding", List.of());
        if (encodings.stream().anyMatch(v -> v.toLowerCase(Locale.ROOT).contains("chunked"))) {
            readChunked(in, body);
        } else if (headers.containsKey("content-length")) {
            long length = parseLength(headers.get("content-length"));
            copy(in, body, length);
        } else {
            copy(in, body, Long.MAX_VALUE);
        }
        return body.toByteArray();
    }

    private static long parseLength(List<String> values) throws IOException {
        try {
            long length = Long.parseLong(values.get(0));
            for (String value : values) {
                if (Long.parseLong(value) != length) {
                    throw new IOException("conflicting Content-Length headers");
                }
            }
            if (length < 0) {
                throw new IOException("negative Content-Length");
            }
            return length;
        } catch (NumberFormatException e) {
            throw new IOException("malformed Content-Length", e);
        }
    }

    private static void readChunked(InputStream in, BoundedBuffer body) throws IOException {
        while (!body.full()) {
            String sizeLine = readLine(in);
            int semicolon = sizeLine.indexOf(';');
            String hex = (semicolon >= 0 ? sizeLine.substring(0, semicolon) : sizeLine).trim();
            long size;
            try {
                size = Long.parseLong(hex, 16);
            } catch (NumberFormatException e) {
                throw new IOException("malformed chunk size", e);
            }
            if (size < 0) {
                throw new IOException("malformed chunk size");
            }
            if (size == 0) {
                return;
            }
            copy(in, body, size);
            if (!body.full()) {
                readLine(in);
            }
        }
    }

    private static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream line = new ByteArrayOutputStream();
        while (true) {
            int b = in.read();
            if (b < 0) {
                throw new EOFException("connection closed inside a chunked body");
            }
            if (b == '\n') {
                byte[] bytes = line.toByteArray();
                int length = bytes.length > 0 && bytes[bytes.length - 1] == '\r' ? bytes.length - 1 : bytes.length;
                return new String(bytes, 0, length, StandardCharsets.ISO_8859_1);
            }
            if (line.size() >= MAX_HEAD_BYTES) {
                throw new IOException("chunk size line too long");
            }
            line.write(b);
        }
    }

    /** Copies up to {@code length} bytes, or to the end of the stream when it is unbounded. */
    private static void copy(InputStream in, BoundedBuffer body, long length) throws IOException {
        byte[] buffer = new byte[8192];
        long remaining = length;
        while (remaining > 0 && !body.full()) {
            int n = in.read(buffer, 0, (int) Math.min(buffer.length, remaining));
            if (n < 0) {
                if (length != Long.MAX_VALUE) {
                    throw new EOFException("connection closed before the response body ended");
                }
                return;
            }
            body.write(buffer, n);
            remaining -= n;
        }
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    /**
     * Collects a body up to a limit. Past it, a 2xx body is refused, since it must not be parsed
     * from a prefix, and an error body is cut off.
     */
    private static final class BoundedBuffer {
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();
        private final int limit;
        private final boolean refuseOverflow;
        private final int status;

        BoundedBuffer(int limit, boolean refuseOverflow, int status) {
            this.limit = limit;
            this.refuseOverflow = refuseOverflow;
            this.status = status;
        }

        void write(byte[] bytes, int length) {
            int room = limit - out.size();
            if (length > room) {
                if (refuseOverflow) {
                    throw new ResponseBodyTooLargeException(status, limit);
                }
                out.write(bytes, 0, room);
                return;
            }
            out.write(bytes, 0, length);
        }

        /** Whether an error body has reached its limit, so reading can stop. */
        boolean full() {
            return !refuseOverflow && out.size() >= limit;
        }

        byte[] toByteArray() {
            return out.toByteArray();
        }
    }
}
