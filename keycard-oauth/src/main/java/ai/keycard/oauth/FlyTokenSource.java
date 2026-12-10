package ai.keycard.oauth;

import com.nimbusds.jose.util.JSONObjectUtils;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.SocketTimeoutException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * Fetches an OIDC identity token from the Fly.io Machines API over the Machine's local Unix
 * socket. Covers workloads running on Fly Machines.
 *
 * <p>Each call sends {@code POST /v1/tokens/oidc} to the socket, with the JSON body {@code
 * {"aud": audience}} when an audience is set and {@code {}} otherwise. The socket is not probed at
 * construction; a socket that can't be reached surfaces at the first fetch.
 *
 * <pre>{@code
 * FlyTokenSource source = FlyTokenSource.builder().audience("https://acme.keycard.cloud").build();
 * }</pre>
 */
public final class FlyTokenSource implements IdentityTokenSource {

    /** The Machines API socket on a Fly Machine. */
    public static final Path DEFAULT_SOCKET_PATH = Path.of("/.fly/api");

    /** The default bound on each token request: 5 seconds. */
    public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(5);

    static final String TOKEN_PATH = "/v1/tokens/oidc";

    private static final int MAX_HEADER_BYTES = 64 * 1024;
    private static final int MAX_RESPONSE_BYTES = MAX_HEADER_BYTES + KeycardHttpTransport.MAX_RESPONSE_BODY_BYTES;

    private final @Nullable String audience;
    private final Path socketPath;
    private final Duration timeout;

    private FlyTokenSource(Builder builder) {
        this.audience = builder.audience;
        this.socketPath = builder.socketPath;
        this.timeout = builder.timeout;
    }

    /**
     * A builder with the default socket, no audience and a 5 second timeout.
     *
     * @return a new builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Requests a token from the Machines API.
     *
     * @return the token
     * @throws WorkloadIdentityRuntimeException when the socket can't be reached, the request times
     *     out, the calling thread is interrupted (the interrupt flag stays set), the response is
     *     malformed, the API answers non-200, or the token is empty; retryable for an unreachable socket, a timeout, an
     *     interrupt, HTTP 429 and 5xx
     */
    @Override
    public String identityToken() {
        Response response;
        try {
            response = post(requestBody());
        } catch (RequestInterruptedException e) {
            throw new WorkloadIdentityRuntimeException(
                    "the Fly Machines API request was interrupted",
                    WorkloadIdentityRuntimeException.SOURCE_FLY,
                    new NetworkException(
                            "Fly Machines API request on socket " + socketPath + " was interrupted", e.getCause()),
                    true);
        } catch (MalformedResponseException e) {
            throw new WorkloadIdentityRuntimeException(
                    "the Fly Machines API returned a malformed response: " + e.getMessage(),
                    WorkloadIdentityRuntimeException.SOURCE_FLY,
                    e);
        } catch (IOException e) {
            throw new WorkloadIdentityRuntimeException(
                    "calling the Fly Machines API socket " + socketPath + " failed (is this running on a Fly Machine?)",
                    WorkloadIdentityRuntimeException.SOURCE_FLY,
                    new NetworkException("Fly Machines API socket " + socketPath + " unreachable", e),
                    true);
        }
        if (response.status() != 200) {
            throw new WorkloadIdentityRuntimeException(
                    "the Fly Machines API returned HTTP " + response.status(),
                    WorkloadIdentityRuntimeException.SOURCE_FLY,
                    new HttpStatusException("Fly OIDC token request failed", response.status(), response.body()),
                    HttpStatusException.isRetryableStatus(response.status()));
        }
        String token = response.body().strip();
        if (token.isEmpty()) {
            throw new WorkloadIdentityRuntimeException(
                    "the Fly Machines API returned an empty token", WorkloadIdentityRuntimeException.SOURCE_FLY, null);
        }
        return token;
    }

    @Override
    public String toString() {
        return "FlyTokenSource[" + socketPath + "]";
    }

    private String requestBody() {
        return audience == null ? "{}" : JSONObjectUtils.toJSONString(Map.of("aud", audience));
    }

    private Response post(String body) throws IOException {
        byte[] payload = body.getBytes(StandardCharsets.UTF_8);
        String head = "POST " + TOKEN_PATH + " HTTP/1.1\r\n"
                + "Host: localhost\r\n"
                + "Content-Type: application/json\r\n"
                + "Accept: */*\r\n"
                + "Content-Length: " + payload.length + "\r\n"
                + "Connection: close\r\n\r\n";
        if (Thread.currentThread().isInterrupted()) {
            throw new RequestInterruptedException();
        }
        long deadline = System.nanoTime() + timeout.toNanos();
        try (SocketChannel channel = SocketChannel.open(StandardProtocolFamily.UNIX);
                Selector selector = Selector.open()) {
            channel.configureBlocking(false);
            SelectionKey key = channel.register(selector, 0);
            if (!channel.connect(UnixDomainSocketAddress.of(socketPath))) {
                do {
                    await(selector, key, SelectionKey.OP_CONNECT, deadline);
                } while (!channel.finishConnect());
            }
            ByteBuffer request = ByteBuffer.allocate(head.length() + payload.length);
            request.put(head.getBytes(StandardCharsets.US_ASCII)).put(payload).flip();
            while (request.hasRemaining()) {
                if (channel.write(request) == 0) {
                    await(selector, key, SelectionKey.OP_WRITE, deadline);
                }
            }
            return parse(readAll(channel, selector, key, deadline));
        }
    }

    private byte[] readAll(SocketChannel channel, Selector selector, SelectionKey key, long deadline)
            throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteBuffer buffer = ByteBuffer.allocate(8192);
        while (true) {
            await(selector, key, SelectionKey.OP_READ, deadline);
            int read = channel.read(buffer);
            if (read < 0) {
                return out.toByteArray();
            }
            out.write(buffer.array(), 0, buffer.position());
            buffer.clear();
            if (out.size() > MAX_RESPONSE_BYTES) {
                throw new MalformedResponseException("response exceeds " + MAX_RESPONSE_BYTES + " bytes");
            }
        }
    }

    private void await(Selector selector, SelectionKey key, int ops, long deadline) throws IOException {
        key.interestOps(ops);
        while (true) {
            if (Thread.currentThread().isInterrupted()) {
                throw new RequestInterruptedException();
            }
            long remaining = deadline - System.nanoTime();
            if (remaining <= 0) {
                throw new SocketTimeoutException("request not complete within " + timeout);
            }
            int ready = selector.select(Math.max(1, Duration.ofNanos(remaining).toMillis()));
            selector.selectedKeys().clear();
            if (ready > 0) {
                return;
            }
        }
    }

    private static Response parse(byte[] raw) throws IOException {
        if (raw.length == 0) {
            throw new IOException("connection closed before a response");
        }
        int split = indexOf(raw, new byte[] {'\r', '\n', '\r', '\n'}, 0);
        if (split < 0) {
            throw new MalformedResponseException("incomplete response headers");
        }
        String[] lines = new String(raw, 0, split, StandardCharsets.ISO_8859_1).split("\r\n");
        String[] statusLine = lines[0].split(" ", 3);
        if (statusLine.length < 2 || !statusLine[0].startsWith("HTTP/1.")) {
            throw new MalformedResponseException("bad status line");
        }
        int status;
        try {
            status = Integer.parseInt(statusLine[1]);
        } catch (NumberFormatException e) {
            throw new MalformedResponseException("bad status code");
        }
        boolean chunked = false;
        int contentLength = -1;
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon <= 0) {
                continue;
            }
            String name = lines[i].substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String value = lines[i].substring(colon + 1).trim();
            if (name.equals("transfer-encoding")) {
                chunked = value.toLowerCase(Locale.ROOT).contains("chunked");
            } else if (name.equals("content-length")) {
                try {
                    contentLength = Integer.parseInt(value);
                } catch (NumberFormatException e) {
                    throw new MalformedResponseException("bad Content-Length");
                }
            }
        }
        int start = split + 4;
        byte[] body;
        if (chunked) {
            body = dechunk(raw, start);
        } else if (contentLength >= 0) {
            if (raw.length - start < contentLength) {
                throw new IOException("connection closed before the full body");
            }
            body = Arrays.copyOfRange(raw, start, start + contentLength);
        } else {
            body = Arrays.copyOfRange(raw, start, raw.length);
        }
        return new Response(status, new String(body, StandardCharsets.UTF_8));
    }

    private static byte[] dechunk(byte[] raw, int start) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int position = start;
        while (true) {
            int lineEnd = indexOf(raw, new byte[] {'\r', '\n'}, position);
            if (lineEnd < 0) {
                throw new IOException("connection closed inside a chunked body");
            }
            String sizeField = new String(raw, position, lineEnd - position, StandardCharsets.ISO_8859_1);
            int extension = sizeField.indexOf(';');
            if (extension >= 0) {
                sizeField = sizeField.substring(0, extension);
            }
            int size;
            try {
                size = Integer.parseInt(sizeField.trim(), 16);
            } catch (NumberFormatException e) {
                throw new MalformedResponseException("bad chunk size");
            }
            if (size < 0 || size > KeycardHttpTransport.MAX_RESPONSE_BODY_BYTES) {
                throw new MalformedResponseException("bad chunk size");
            }
            if (size == 0) {
                return out.toByteArray();
            }
            int dataStart = lineEnd + 2;
            if (raw.length - dataStart < size + 2) {
                throw new IOException("connection closed inside a chunked body");
            }
            out.write(raw, dataStart, size);
            position = dataStart + size + 2;
        }
    }

    private static int indexOf(byte[] haystack, byte[] needle, int from) {
        outer:
        for (int i = from; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    private record Response(int status, String body) {}

    /** A response the source couldn't parse as HTTP/1.1; not a transport failure. */
    private static final class MalformedResponseException extends IOException {
        private static final long serialVersionUID = 1L;

        MalformedResponseException(String message) {
            super(message);
        }
    }

    /** The calling thread was interrupted mid-request; the interrupt flag is left set. */
    private static final class RequestInterruptedException extends IOException {
        private static final long serialVersionUID = 1L;

        RequestInterruptedException() {
            super("interrupted", new InterruptedException("Fly Machines API request interrupted"));
        }
    }

    /** Configures a {@link FlyTokenSource}. */
    public static final class Builder {

        private @Nullable String audience;
        private Path socketPath = DEFAULT_SOCKET_PATH;
        private Duration timeout = DEFAULT_TIMEOUT;

        private Builder() {}

        /**
         * The audience the token is minted for, typically the zone URL. Unset, the request body is
         * {@code {}} and Fly applies its default audience.
         *
         * @param audience a non-blank audience
         * @return this builder
         * @throws WorkloadIdentityConfigurationException when the audience is blank
         */
        public Builder audience(String audience) {
            Objects.requireNonNull(audience, "audience");
            if (audience.isBlank()) {
                throw new WorkloadIdentityConfigurationException(
                        "audience must not be empty", WorkloadIdentityRuntimeException.SOURCE_FLY, null);
            }
            this.audience = audience;
            return this;
        }

        /**
         * The Machines API socket. Defaults to {@link #DEFAULT_SOCKET_PATH}.
         *
         * @param socketPath the Unix socket path
         * @return this builder
         */
        public Builder socketPath(Path socketPath) {
            this.socketPath = Objects.requireNonNull(socketPath, "socketPath");
            return this;
        }

        /**
         * The bound on each token request, from connect to the last response byte. Defaults to 5
         * seconds.
         *
         * @param timeout a positive duration
         * @return this builder
         * @throws WorkloadIdentityConfigurationException when the timeout is null, zero or negative
         */
        public Builder timeout(Duration timeout) {
            if (timeout == null || timeout.isNegative() || timeout.isZero()) {
                throw new WorkloadIdentityConfigurationException(
                        "timeout must be positive, got " + timeout, WorkloadIdentityRuntimeException.SOURCE_FLY, null);
            }
            this.timeout = timeout;
            return this;
        }

        /**
         * Builds the source.
         *
         * @return the source
         */
        public FlyTokenSource build() {
            return new FlyTokenSource(this);
        }
    }
}
