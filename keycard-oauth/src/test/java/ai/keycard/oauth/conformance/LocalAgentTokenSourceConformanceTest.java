package ai.keycard.oauth.conformance;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import ai.keycard.oauth.AgentCodes;
import ai.keycard.oauth.AgentException;
import ai.keycard.oauth.AgentResponseException;
import ai.keycard.oauth.AgentTokenSource;
import ai.keycard.oauth.ConfigurationException;
import ai.keycard.oauth.HttpStatusException;
import ai.keycard.oauth.KeycardException;
import ai.keycard.oauth.KeycardHttpTransport;
import ai.keycard.oauth.NetworkException;
import ai.keycard.oauth.ResourceTokenSource;
import ai.keycard.oauth.ResourceTransport;
import ai.keycard.oauth.TokenResponse;
import ai.keycard.oauth.TransportRequest;
import ai.keycard.oauth.TransportResponse;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Predicate;
import java.util.stream.Stream;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;

/** delegated-access/local-agent-token-source.md (spec-version 1), Unit Tests and Integration Tests tables. */
class LocalAgentTokenSourceConformanceTest {

    private static final String RESOURCE = "https://api.example";

    private static final Duration TIMEOUT = Duration.ofSeconds(5);

    /**
     * Unix socket paths are limited to about 100 bytes, which a JUnit temp directory under a
     * macOS {@code /var/folders} path can exceed, so sockets go under {@code /tmp}.
     */
    private Path dir;

    @BeforeEach
    void createDirectory() throws IOException {
        dir = Files.createTempDirectory(Path.of("/tmp"), "kc");
    }

    @AfterEach
    void deleteDirectory() throws IOException {
        try (Stream<Path> paths = Files.walk(dir)) {
            for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(path);
            }
        }
    }

    /** A transport double that records each request and answers with one scripted response. */
    static final class Recorder implements KeycardHttpTransport {
        final List<TransportRequest> requests = Collections.synchronizedList(new ArrayList<>());
        volatile TransportResponse response;

        Recorder(int status, String body) {
            this.response = new TransportResponse(status, Map.of(), body);
        }

        static Recorder token(String body) {
            return new Recorder(200, body);
        }

        @Override
        public TransportResponse send(TransportRequest request) {
            requests.add(request);
            return response;
        }
    }

    private static AgentTokenSource.Builder over(Recorder recorder) {
        // Resolution runs on every call even with a replacement transport, so name a socket.
        return AgentTokenSource.builder()
                .environment(Map.of("KEYCARD_SOCKET", "/unused/agent.sock"))
                .transport(recorder);
    }

    private static Map<String, Object> body(TransportRequest request) throws Exception {
        return JSONObjectUtils.parse(request.body());
    }

    /** Mints with the default transport against an environment, returning the failure. */
    private static Throwable mintFailure(Map<String, String> environment) {
        AgentTokenSource source =
                AgentTokenSource.builder().environment(environment).build();
        try {
            source.resourceToken(RESOURCE);
        } catch (Throwable e) {
            return e;
        }
        throw new AssertionError("the mint succeeded");
    }

    // Minting and the wire protocol.

    @Test
    @DisplayName("row 1: one POST to IssueToken with the Connect headers and the request body")
    void row1() throws Exception {
        Recorder agent = Recorder.token("{\"token\": \"t\"}");
        over(agent).workload("digest").build().resourceToken(RESOURCE, List.of("read", "write"));

        assertThat(agent.requests).hasSize(1);
        TransportRequest request = agent.requests.get(0);
        assertThat(request.method()).isEqualTo("POST");
        assertThat(request.uri().getPath()).isEqualTo("/keycard.agent.v1.AgentService/IssueToken");
        assertThat(request.headers())
                .containsEntry("Content-Type", "application/json")
                .containsEntry("Connect-Protocol-Version", "1")
                .containsEntry("Accept-Encoding", "identity");
        assertThat(body(request))
                .containsEntry("resource", RESOURCE)
                .containsEntry("scopes", List.of("read", "write"))
                .containsEntry("workload", "digest");
    }

    @Test
    @DisplayName("row 2: Keycard-Org and Keycard-Zone are sent only when set")
    void row2() throws Exception {
        Recorder agent = Recorder.token("{\"token\": \"t\"}");
        over(agent).org("o-1").zone("z-1").build().resourceToken(RESOURCE);
        over(agent).build().resourceToken(RESOURCE);

        assertThat(agent.requests.get(0).headers())
                .containsEntry("Keycard-Org", "o-1")
                .containsEntry("Keycard-Zone", "z-1");
        assertThat(agent.requests.get(1).headers()).doesNotContainKeys("Keycard-Org", "Keycard-Zone");
    }

    @Test
    @DisplayName("row 3: appId is in the body when set, and absent when unset")
    void row3() throws Exception {
        Recorder agent = Recorder.token("{\"token\": \"t\"}");
        over(agent).appId("incident-digest").build().resourceToken(RESOURCE);
        over(agent).build().resourceToken(RESOURCE);

        assertThat(body(agent.requests.get(0))).containsEntry("appId", "incident-digest");
        assertThat(body(agent.requests.get(1))).doesNotContainKey("appId");
    }

    @Test
    @DisplayName("row 4: a resource a normalizer would rewrite is sent byte for byte")
    void row4() throws Exception {
        String resource = "https://API.Example.COM:443/a/./b/../c";
        Recorder agent = Recorder.token("{\"token\": \"t\"}");
        over(agent).build().resourceToken(resource);

        assertThat(body(agent.requests.get(0))).containsEntry("resource", resource);
    }

    @Test
    @DisplayName("row 5: an empty resource is a configuration error and sends nothing")
    void row5() {
        Recorder agent = Recorder.token("{\"token\": \"t\"}");
        assertThatThrownBy(() -> over(agent).build().resourceToken("")).isInstanceOf(ConfigurationException.class);
        assertThat(agent.requests).isEmpty();
    }

    // Socket resolution.

    @Test
    @DisplayName("row 6: the socket option wins over KEYCARD_SOCKET")
    void row6() throws Exception {
        try (FakeAgent chosen = new FakeAgent(dir.resolve("a.sock"));
                FakeAgent other = new FakeAgent(dir.resolve("b.sock"))) {
            AgentTokenSource.builder()
                    .socket(chosen.socket())
                    .environment(Map.of("KEYCARD_SOCKET", other.socket().toString()))
                    .build()
                    .resourceToken(RESOURCE);

            assertThat(chosen.requests()).hasSize(1);
            assertThat(other.requests()).isEmpty();
        }
    }

    @Test
    @DisplayName("row 7: KEYCARD_SOCKET is read from the environment map, not the process")
    void row7() throws Exception {
        try (FakeAgent agent = new FakeAgent(dir.resolve("a.sock"))) {
            AgentTokenSource.builder()
                    .environment(Map.of("KEYCARD_SOCKET", agent.socket().toString()))
                    .build()
                    .resourceToken(RESOURCE);

            assertThat(agent.requests()).hasSize(1);
        }
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    @DisplayName("row 8: an empty KEYCARD_SOCKET is treated as unset")
    void row8() {
        assertThat(mintFailure(Map.of("KEYCARD_SOCKET", "", "HOME", "/h")))
                .isInstanceOf(NetworkException.class)
                .hasMessageContaining("/h/.local/state/keycard/run/agent.sock");
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    @DisplayName("row 9: HOME alone resolves under .local/state/keycard/run")
    void row9() {
        assertThat(mintFailure(Map.of("HOME", "/h"))).hasMessageContaining("/h/.local/state/keycard/run/agent.sock");
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    @DisplayName("row 10: KEYCARD_HOME wins over HOME")
    void row10() {
        assertThat(mintFailure(Map.of("HOME", "/h", "KEYCARD_HOME", "/k")))
                .hasMessageContaining("/k/.local/state/keycard/run/agent.sock");
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    @DisplayName("row 11: XDG_STATE_HOME replaces the home state directory")
    void row11() {
        assertThat(mintFailure(Map.of("HOME", "/h", "XDG_STATE_HOME", "/s")))
                .hasMessageContaining("/s/keycard/run/agent.sock");
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    @DisplayName("row 12: XDG_RUNTIME_DIR replaces the run directory")
    void row12() {
        assertThat(mintFailure(Map.of("HOME", "/h", "XDG_STATE_HOME", "/s", "XDG_RUNTIME_DIR", "/r")))
                .hasMessageContaining("/r/keycard/agent.sock");
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    @DisplayName("row 13: KEYCARD_AGENT_DIR wins over every other variable")
    void row13() {
        assertThat(mintFailure(Map.of(
                        "HOME", "/h", "XDG_STATE_HOME", "/s", "XDG_RUNTIME_DIR", "/r", "KEYCARD_AGENT_DIR", "/a")))
                .hasMessageContaining("/a/agent.sock");
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    @DisplayName("row 14: keycard.toml in the working directory is not read")
    void row14() throws IOException {
        Path toml = Path.of("keycard.toml").toAbsolutePath();
        if (Files.exists(toml)) {
            throw new IllegalStateException(toml + " already exists; this test will not overwrite it");
        }
        Files.writeString(toml, "[home]\ndir = \"/t\"\n\n[agent]\nDir = \"/t/agent\"\n");
        try {
            assertThat(mintFailure(Map.of("HOME", "/h")))
                    .hasMessageContaining("/h/.local/state/keycard/run/agent.sock");
        } finally {
            Files.delete(toml);
        }
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    @DisplayName("row 15: an empty environment is a configuration error naming KEYCARD_SOCKET and HOME")
    void row15() {
        assertThat(mintFailure(Map.of()))
                .isInstanceOf(ConfigurationException.class)
                .hasMessageContaining("KEYCARD_SOCKET")
                .hasMessageContaining("HOME");
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    @DisplayName("row 16: a failed connect names the path and keycard agent start, and creates nothing")
    void row16() throws IOException {
        Throwable failure = mintFailure(Map.of("HOME", dir.toString()));

        assertThat(failure)
                .isInstanceOf(NetworkException.class)
                .hasMessageContaining(
                        dir.resolve(".local/state/keycard/run/agent.sock").toString())
                .hasMessageContaining("keycard agent start");
        try (Stream<Path> entries = Files.list(dir)) {
            assertThat(entries).isEmpty();
        }
    }

    @Test
    @DisplayName("row 17: the stub agent behind a real Unix socket returns a token")
    void row17() throws Exception {
        try (FakeAgent agent = new FakeAgent(dir.resolve("a.sock"))) {
            TokenResponse token = AgentTokenSource.builder()
                    .socket(agent.socket())
                    .environment(Map.of())
                    .build()
                    .resourceToken(RESOURCE);

            assertThat(token.accessToken()).isEqualTo("agent-token");
            assertThat(token.tokenType()).isEqualTo("Bearer");
        }
    }

    @Test
    @DisplayName("row 18: the same request twice reaches the agent twice")
    void row18() throws Exception {
        Recorder agent = Recorder.token("{\"token\": \"t\"}");
        AgentTokenSource source = over(agent).build();
        source.resourceToken(RESOURCE, List.of("a"));
        source.resourceToken(RESOURCE, List.of("a"));

        assertThat(agent.requests).hasSize(2);
    }

    // The returned token.

    @Test
    @DisplayName("row 24: no expiresAt gives a null expiresIn")
    void row24() throws Exception {
        assertThat(over(Recorder.token("{\"token\": \"t\"}"))
                        .build()
                        .resourceToken(RESOURCE)
                        .expiresIn())
                .isNull();
    }

    @Test
    @DisplayName("row 25: an expiresAt in the past gives an expiresIn of zero")
    void row25() throws Exception {
        assertThat(over(Recorder.token("{\"token\": \"t\", \"expiresAt\": \"2000-01-01T00:00:00Z\"}"))
                        .build()
                        .resourceToken(RESOURCE)
                        .expiresIn())
                .isEqualTo(Duration.ZERO);
    }

    @Test
    @DisplayName("row 26: nine fractional digits parse, and expiresIn uses the injected clock")
    void row26() throws Exception {
        Clock clock = Clock.fixed(Instant.parse("2026-01-01T00:00:00Z"), ZoneOffset.UTC);
        TokenResponse token = over(Recorder.token(
                        "{\"token\": \"t\", \"expiresAt\": \"2026-01-01T00:01:40.123456789Z\"}"))
                .clock(clock)
                .build()
                .resourceToken(RESOURCE);

        assertThat(token.expiresIn()).isEqualTo(Duration.ofSeconds(100));
    }

    @Test
    @DisplayName("row 27: the reported scopes become the token's scope")
    void row27() throws Exception {
        TokenResponse token = over(Recorder.token("{\"token\": \"t\", \"scopes\": [\"a\", \"b\"]}"))
                .build()
                .resourceToken(RESOURCE, List.of("a"));

        assertThat(token.scope()).containsExactly("a", "b");
    }

    @Test
    @DisplayName("row 28: no reported scopes leaves the scope absent, not the requested one")
    void row28() throws Exception {
        assertThat(over(Recorder.token("{\"token\": \"t\"}"))
                        .build()
                        .resourceToken(RESOURCE, List.of("a"))
                        .scope())
                .isNull();
    }

    // Agent errors.

    private static final Map<String, @Nullable Predicate<Throwable>> PREDICATES = predicates();

    private static Map<String, @Nullable Predicate<Throwable>> predicates() {
        Map<String, @Nullable Predicate<Throwable>> predicates = new LinkedHashMap<>();
        predicates.put(AgentCodes.PERMISSION_DENIED, AgentException::isDeclined);
        predicates.put(AgentCodes.RESOURCE_EXHAUSTED, AgentException::isRateLimited);
        predicates.put(AgentCodes.FAILED_PRECONDITION, AgentException::isPrompterUnavailable);
        predicates.put(AgentCodes.UNAUTHENTICATED, AgentException::isAuthorizationRequired);
        predicates.put(AgentCodes.NOT_FOUND, AgentException::isApplicationNotFound);
        predicates.put(AgentCodes.UNAVAILABLE, AgentException::isUnavailable);
        predicates.put(AgentCodes.INVALID_ARGUMENT, null);
        predicates.put(AgentCodes.INTERNAL, null);
        predicates.put(AgentCodes.UNKNOWN, null);
        return predicates;
    }

    private static AgentException refusal(String code) {
        Recorder agent = new Recorder(403, "{\"code\": \"" + code + "\", \"message\": \"run keycard auth signin\"}");
        try {
            over(agent).build().resourceToken(RESOURCE);
        } catch (AgentException e) {
            return e;
        } catch (InterruptedException e) {
            throw new AssertionError(e);
        }
        throw new AssertionError("no agent error for " + code);
    }

    @Test
    @DisplayName("row 29: each agent code is an agent error, and exactly its predicate matches")
    void row29() {
        PREDICATES.forEach((code, own) -> {
            AgentException error = refusal(code);
            assertThat(error.code()).isEqualTo(code);
            assertThat(error.getMessage()).isEqualTo("run keycard auth signin");
            PREDICATES.forEach((other, predicate) -> {
                if (predicate != null) {
                    assertThat(predicate.test(error))
                            .as("%s predicate on %s", other, code)
                            .isEqualTo(predicate == own);
                }
            });
        });
    }

    @Test
    @DisplayName("row 30: the predicates match an agent error the caller wrapped")
    void row30() {
        RuntimeException wrapped =
                new RuntimeException("outer", new KeycardException("middle", refusal("permission_denied")));

        assertThat(AgentException.isDeclined(wrapped)).isTrue();
        assertThat(AgentException.isUnavailable(wrapped)).isFalse();
    }

    @Test
    @DisplayName("row 31: a non-200 response without a Connect error object is an HTTP error")
    void row31() {
        for (String body : List.of("<html>bad gateway</html>", "null")) {
            assertThatThrownBy(() -> over(new Recorder(502, body)).build().resourceToken(RESOURCE))
                    .as(body)
                    .isInstanceOf(HttpStatusException.class)
                    .isNotInstanceOf(AgentException.class)
                    .satisfies(
                            e -> assertThat(((HttpStatusException) e).status()).isEqualTo(502));
        }
    }

    @Test
    @DisplayName("row 32: a 200 body without a token is an agent response error")
    void row32() {
        for (String body : List.of("{\"token\": \"\"}", "{}", "not json", "null")) {
            assertThatThrownBy(() -> over(Recorder.token(body)).build().resourceToken(RESOURCE))
                    .as(body)
                    .isInstanceOf(AgentResponseException.class);
        }
    }

    @Test
    @DisplayName("row 33: a token holding CR LF is an agent response error")
    void row33() {
        assertThatThrownBy(() -> over(Recorder.token("{\"token\": \"a\\r\\nb\"}"))
                        .build()
                        .resourceToken(RESOURCE))
                .isInstanceOf(AgentResponseException.class)
                .hasMessageNotContaining("a\r\nb");
    }

    @Test
    @DisplayName("row 34: only resource_exhausted and unavailable are retryable")
    void row34() {
        PREDICATES
                .keySet()
                .forEach(code -> assertThat(refusal(code).retryable())
                        .as(code)
                        .isEqualTo(code.equals("resource_exhausted") || code.equals("unavailable")));
    }

    // The resource transport.

    /** A source that counts its calls and returns {@code token}. */
    static final class StubSource implements ResourceTokenSource {
        final AtomicInteger calls = new AtomicInteger();

        @Override
        public TokenResponse resourceToken(String resource, List<String> scopes) {
            calls.incrementAndGet();
            return new TokenResponse("tok", "Bearer", null, null, null, null, null, Map.of());
        }
    }

    private static TransportRequest get(String url, Map<String, String> headers) {
        return new TransportRequest("GET", URI.create(url), headers, null, TIMEOUT);
    }

    @Test
    @DisplayName("row 35: a request through the resource transport carries Authorization: Bearer <token>")
    void row35() {
        Recorder resource = new Recorder(200, "");
        ResourceTransport.builder()
                .source(new StubSource())
                .resource(RESOURCE)
                .transport(resource)
                .build()
                .send(get(RESOURCE + "/x", Map.of()));

        assertThat(resource.requests.get(0).headers()).containsEntry("Authorization", "Bearer tok");
    }

    @Test
    @DisplayName("row 36: a declined source error reaches the caller unwrapped, and nothing is sent")
    void row36() {
        Recorder resource = new Recorder(200, "");
        AgentException declined = new AgentException(AgentCodes.PERMISSION_DENIED, "declined");
        ResourceTransport transport = ResourceTransport.builder()
                .source((r, s) -> {
                    throw declined;
                })
                .resource(RESOURCE)
                .transport(resource)
                .build();

        assertThatThrownBy(() -> transport.send(get(RESOURCE + "/x", Map.of())))
                .isSameAs(declined)
                .matches(AgentException::isDeclined);
        assertThat(resource.requests).isEmpty();
    }

    @Test
    @DisplayName("row 37: a resource transport without a source, then without a resource, is a configuration error")
    void row37() {
        assertThatThrownBy(() -> ResourceTransport.builder().resource(RESOURCE).build())
                .isInstanceOf(ConfigurationException.class);
        assertThatThrownBy(() ->
                        ResourceTransport.builder().source(new StubSource()).build())
                .isInstanceOf(ConfigurationException.class);
    }

    @Test
    @DisplayName("row 38: the caller's request is unchanged")
    void row38() {
        TransportRequest request = get(RESOURCE + "/x", Map.of("Authorization", "Bearer app"));
        ResourceTransport.builder()
                .source(new StubSource())
                .resource(RESOURCE)
                .transport(new Recorder(200, ""))
                .build()
                .send(request);

        assertThat(request.headers()).containsExactly(Map.entry("Authorization", "Bearer app"));
    }

    @Test
    @DisplayName("row 39: scopes that are a string, or hold a non-string, are an agent response error")
    void row39() {
        for (String body :
                List.of("{\"token\": \"t\", \"scopes\": \"a\"}", "{\"token\": \"t\", \"scopes\": [\"a\", 1]}")) {
            assertThatThrownBy(() -> over(Recorder.token(body)).build().resourceToken(RESOURCE))
                    .as(body)
                    .isInstanceOf(AgentResponseException.class);
        }
    }

    @Test
    @DisplayName("row 40: a null expiresAt gives a null expiresIn")
    void row40() throws Exception {
        assertThat(over(Recorder.token("{\"token\": \"t\", \"expiresAt\": null}"))
                        .build()
                        .resourceToken(RESOURCE)
                        .expiresIn())
                .isNull();
    }

    @Test
    @DisplayName("row 41: an empty socket option is treated as unset")
    void row41() throws Exception {
        try (FakeAgent agent = new FakeAgent(dir.resolve("a.sock"))) {
            AgentTokenSource.builder()
                    .socket(Path.of(""))
                    .environment(Map.of("KEYCARD_SOCKET", agent.socket().toString()))
                    .build()
                    .resourceToken(RESOURCE);

            assertThat(agent.requests()).hasSize(1);
        }
    }

    @Test
    @DisplayName("row 42: an org or zone holding CR LF is a configuration error, and nothing is sent")
    void row42() {
        Recorder agent = Recorder.token("{\"token\": \"t\"}");
        assertThatThrownBy(() -> over(agent).org("o\r\nX-Injected: 1")).isInstanceOf(ConfigurationException.class);
        assertThatThrownBy(() -> over(agent).zone("z\r\nX-Injected: 1")).isInstanceOf(ConfigurationException.class);
        assertThat(agent.requests).isEmpty();
    }

    @Test
    @DisplayName("row 43: a 200 body over 1 MiB is an agent response error")
    void row43() throws Exception {
        String padded =
                "{\"token\": \"t\", \"pad\": \"" + "x".repeat(KeycardHttpTransport.MAX_RESPONSE_BODY_BYTES) + "\"}";
        assertThatThrownBy(() -> over(Recorder.token(padded)).build().resourceToken(RESOURCE))
                .isInstanceOf(AgentResponseException.class);

        try (FakeAgent agent = new FakeAgent(dir.resolve("a.sock"))) {
            agent.replyJson(200, padded);
            assertThatThrownBy(() -> AgentTokenSource.builder()
                            .socket(agent.socket())
                            .build()
                            .resourceToken(RESOURCE))
                    .isInstanceOf(AgentResponseException.class);
        }
    }

    @Test
    @DisplayName("a 200 response with non-identity content encoding is refused before decoding")
    void contentEncoding() throws Exception {
        try (FakeAgent agent = new FakeAgent(dir.resolve("a.sock"))) {
            agent.replyRaw("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 1\r\n\r\n"
                    .getBytes(StandardCharsets.UTF_8));
            assertThatThrownBy(() -> AgentTokenSource.builder()
                            .socket(agent.socket())
                            .build()
                            .resourceToken(RESOURCE))
                    .isInstanceOf(AgentResponseException.class)
                    .hasMessageContaining("content encoding");
        }
    }

    @Test
    @DisplayName("row 44: a token that is not valid UTF-8 is an agent response error")
    void row44() throws Exception {
        try (FakeAgent agent = new FakeAgent(dir.resolve("a.sock"))) {
            byte[] prefix = "{\"token\": \"a".getBytes(StandardCharsets.UTF_8);
            byte[] suffix = "b\"}".getBytes(StandardCharsets.UTF_8);
            byte[] body = new byte[prefix.length + 1 + suffix.length];
            System.arraycopy(prefix, 0, body, 0, prefix.length);
            body[prefix.length] = (byte) 0xff;
            System.arraycopy(suffix, 0, body, prefix.length + 1, suffix.length);
            agent.reply(200, body);

            assertThatThrownBy(() -> AgentTokenSource.builder()
                            .socket(agent.socket())
                            .build()
                            .resourceToken(RESOURCE))
                    .isInstanceOf(AgentResponseException.class);
        }
        assertThatThrownBy(() -> over(Recorder.token("{\"token\": \"a\\udc80b\"}"))
                        .build()
                        .resourceToken(RESOURCE))
                .isInstanceOf(AgentResponseException.class);
    }

    @Test
    @DisplayName("a token with a character above U+00FF cannot be minted")
    void tokenOutsideHeaderRange() {
        for (String character : List.of("\\u0100", "\\ufffd")) {
            assertThatThrownBy(() -> over(Recorder.token("{\"token\": \"a" + character + "b\"}"))
                            .build()
                            .resourceToken(RESOURCE))
                    .as(character)
                    .isInstanceOf(AgentResponseException.class)
                    .hasMessageContaining("above U+00FF");
        }
    }

    @Test
    @DisplayName("row 45: the resource's origin matches without regard to case or an explicit default port")
    void row45() {
        Recorder resource = new Recorder(200, "");
        ResourceTransport transport = ResourceTransport.builder()
                .source(new StubSource())
                .resource("https://API.example")
                .transport(resource)
                .build();
        transport.send(get("https://api.example/x", Map.of()));
        transport.send(get("https://api.example:443/y", Map.of()));

        assertThat(resource.requests)
                .allSatisfy(r -> assertThat(r.headers()).containsEntry("Authorization", "Bearer tok"));
    }

    @Test
    @DisplayName("row 46: a request to another origin is sent unchanged, and the source is not called")
    void row46() {
        Recorder resource = new Recorder(200, "");
        StubSource source = new StubSource();
        ResourceTransport transport = ResourceTransport.builder()
                .source(source)
                .resource(RESOURCE)
                .transport(resource)
                .build();
        for (String url : List.of("https://other.example/x", "http://api.example/x", "https://api.example:8443/x")) {
            transport.send(get(url, Map.of("Authorization", "Bearer app")));
        }

        assertThat(resource.requests)
                .allSatisfy(r -> assertThat(r.headers()).containsExactly(Map.entry("Authorization", "Bearer app")));
        assertThat(source.calls).hasValue(0);
    }

    @Test
    @DisplayName("row 47: an http resource on a host that is not loopback is a configuration error")
    void row47() {
        StubSource source = new StubSource();
        assertThatThrownBy(() -> ResourceTransport.builder()
                        .source(source)
                        .resource("http://api.example")
                        .build())
                .isInstanceOf(ConfigurationException.class);
        assertThat(source.calls).hasValue(0);
    }

    @Test
    @DisplayName("row 48: an http resource on a loopback host carries the token")
    void row48() {
        for (String origin : List.of("http://localhost:8080", "http://127.0.0.1", "http://[::1]:3000")) {
            Recorder resource = new Recorder(200, "");
            ResourceTransport.builder()
                    .source(new StubSource())
                    .resource(origin)
                    .transport(resource)
                    .build()
                    .send(get(origin + "/x", Map.of()));

            assertThat(resource.requests.get(0).headers()).as(origin).containsEntry("Authorization", "Bearer tok");
        }
    }

    @Test
    @DisplayName("row 49: a resource with no origin is a configuration error")
    void row49() {
        for (String resource : List.of("urn:example:api", "api.example")) {
            assertThatThrownBy(() -> ResourceTransport.builder()
                            .source(new StubSource())
                            .resource(resource)
                            .build())
                    .as(resource)
                    .isInstanceOf(ConfigurationException.class);
        }
    }

    @Test
    @DisplayName("row 50: two Authorization headers become one, the token")
    void row50() {
        Recorder resource = new Recorder(200, "");
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Authorization", "Bearer app");
        headers.put("authorization", "Basic x");
        ResourceTransport.builder()
                .source(new StubSource())
                .resource(RESOURCE)
                .transport(resource)
                .build()
                .send(get(RESOURCE + "/x", headers));

        assertThat(resource.requests.get(0).headers()).containsExactly(Map.entry("Authorization", "Bearer tok"));
    }

    /** A loopback HTTP server answering {@code /start} with a 302 to {@code location}, else 200. */
    private static HttpServer server(List<String> seen, @Nullable String location) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            seen.add(exchange.getRequestURI().getPath() + " "
                    + exchange.getRequestHeaders().getFirst("Authorization"));
            if (location != null && exchange.getRequestURI().getPath().equals("/start")) {
                exchange.getResponseHeaders().add("Location", location);
                exchange.sendResponseHeaders(302, -1);
            } else {
                exchange.sendResponseHeaders(200, -1);
            }
            exchange.close();
        });
        server.start();
        return server;
    }

    private static String origin(HttpServer server) {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @Test
    @DisplayName("row 51: a redirect to another origin is not followed, so no hop carries the token")
    void row51() throws IOException {
        List<String> other = Collections.synchronizedList(new ArrayList<>());
        HttpServer elsewhere = server(other, null);
        List<String> seen = Collections.synchronizedList(new ArrayList<>());
        HttpServer resource = server(seen, origin(elsewhere) + "/x");
        try {
            TransportResponse response = ResourceTransport.builder()
                    .source(new StubSource())
                    .resource(origin(resource))
                    .build()
                    .send(get(origin(resource) + "/start", Map.of()));

            assertThat(response.status()).isEqualTo(302);
            assertThat(response.header("Location")).isEqualTo(origin(elsewhere) + "/x");
            assertThat(seen).containsExactly("/start Bearer tok");
            assertThat(other).isEmpty();
        } finally {
            resource.stop(0);
            elsewhere.stop(0);
        }
    }

    @Test
    @DisplayName("row 52: a redirect within the origin returns to the caller, and the hop it sends carries the token")
    void row52() throws IOException {
        List<String> seen = Collections.synchronizedList(new ArrayList<>());
        HttpServer resource = server(seen, "/next");
        try {
            ResourceTransport transport = ResourceTransport.builder()
                    .source(new StubSource())
                    .resource(origin(resource))
                    .build();
            TransportResponse response = transport.send(get(origin(resource) + "/start", Map.of()));
            assertThat(response.status()).isEqualTo(302);
            assertThat(seen).containsExactly("/start Bearer tok");

            transport.send(get(origin(resource) + response.header("Location"), Map.of()));
            assertThat(seen).containsExactly("/start Bearer tok", "/next Bearer tok");
        } finally {
            resource.stop(0);
        }
    }

    @Test
    @DisplayName(
            "row 53: wrapping a client that follows redirects is a configuration error, before the source is called")
    void row53() {
        StubSource source = new StubSource();
        assertThatThrownBy(() -> ResourceTransport.builder()
                        .source(source)
                        .resource(RESOURCE)
                        .transport(redirectFollowingTransport())
                        .build())
                .isInstanceOf(ConfigurationException.class);
        assertThat(source.calls).hasValue(0);
    }

    // Java's idiom rows in Divergences & parity.

    @Test
    @DisplayName("an agent transport that follows redirects is refused")
    void agentTransportFollowingRedirects() {
        assertThatThrownBy(() -> AgentTokenSource.builder().transport(redirectFollowingTransport()))
                .isInstanceOf(ConfigurationException.class)
                .hasMessage("transport follows redirects");
    }

    private static KeycardHttpTransport redirectFollowingTransport() {
        return new KeycardHttpTransport() {
            @Override
            public TransportResponse send(TransportRequest request) {
                throw new AssertionError("redirect-following transport must not send requests");
            }

            @Override
            public void requireRedirectsDisabled() {
                throw new ConfigurationException("transport follows redirects");
            }
        };
    }

    @Test
    @DisplayName("a truncated response from the default socket reports the failure without a startup hint")
    void truncatedResponse() throws Exception {
        Path socket = dir.resolve("agent.sock");
        try (FakeAgent agent = new FakeAgent(socket)) {
            agent.replyRaw("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nx".getBytes(StandardCharsets.UTF_8));

            assertThat(mintFailure(Map.of("KEYCARD_AGENT_DIR", dir.toString())))
                    .isInstanceOf(NetworkException.class)
                    .hasMessageContaining("request to socket " + socket)
                    .hasMessageContaining("the keycard agent daemon's default socket")
                    .hasMessageContaining("connection closed before the response body ended")
                    .hasMessageNotContaining("keycard agent start");
        }
    }

    @Test
    @DisplayName("an interrupt while waiting on the agent throws InterruptedException, caused by the NetworkException")
    void interruptWhileWaiting() throws Exception {
        try (FakeAgent agent = new FakeAgent(dir.resolve("a.sock"))) {
            agent.hang();
            AgentTokenSource source =
                    AgentTokenSource.builder().socket(agent.socket()).build();
            CompletableFuture<Throwable> failure = new CompletableFuture<>();
            Thread caller = new Thread(() -> {
                try {
                    source.resourceToken(RESOURCE);
                    failure.complete(null);
                } catch (Throwable e) {
                    failure.complete(e);
                }
            });
            caller.start();
            agent.awaitRequest();
            caller.interrupt();

            assertThat(failure.get(5, TimeUnit.SECONDS))
                    .isInstanceOf(InterruptedException.class)
                    .hasCauseInstanceOf(NetworkException.class);
        }
    }

    @Test
    @DisplayName("an interrupt during the resource transport's mint is a NetworkException, with the flag left set")
    void interruptDuringResourceMint() throws InterruptedException, ExecutionException {
        ResourceTransport transport = ResourceTransport.builder()
                .source((r, s) -> {
                    throw new InterruptedException("stopped");
                })
                .resource(RESOURCE)
                .transport(new Recorder(200, ""))
                .build();
        CompletableFuture<Object[]> outcome = new CompletableFuture<>();
        Thread caller = new Thread(() -> {
            try {
                transport.send(get(RESOURCE + "/x", Map.of()));
                outcome.complete(new Object[] {null, false});
            } catch (Throwable e) {
                outcome.complete(new Object[] {e, Thread.currentThread().isInterrupted()});
            }
        });
        caller.start();
        caller.join();

        Object[] result = outcome.get();
        assertThat((Throwable) result[0])
                .isInstanceOf(NetworkException.class)
                .hasCauseInstanceOf(InterruptedException.class)
                .matches(e -> ((KeycardException) e).retryable());
        assertThat((Boolean) result[1]).isTrue();
    }

    @Test
    @DisplayName("the agent request carries Duration.ofNanos(Long.MAX_VALUE) as its timeout")
    void agentRequestTimeout() throws Exception {
        Recorder agent = Recorder.token("{\"token\": \"t\"}");
        over(agent).build().resourceToken(RESOURCE);

        assertThat(agent.requests.get(0).timeout()).isEqualTo(Duration.ofNanos(Long.MAX_VALUE));
    }

    @Test
    @DisplayName("a resource, scope, workload, app id, org or zone holding a lone surrogate is a configuration error")
    void loneSurrogates() {
        Recorder agent = Recorder.token("{\"token\": \"t\"}");
        String lone = "a\udc80";
        assertThatThrownBy(() -> over(agent).build().resourceToken(lone)).isInstanceOf(ConfigurationException.class);
        assertThatThrownBy(() -> over(agent).build().resourceToken(RESOURCE, List.of(lone)))
                .isInstanceOf(ConfigurationException.class);
        assertThatThrownBy(() -> over(agent).workload(lone)).isInstanceOf(ConfigurationException.class);
        assertThatThrownBy(() -> over(agent).appId(lone)).isInstanceOf(ConfigurationException.class);
        assertThatThrownBy(() -> over(agent).org(lone)).isInstanceOf(ConfigurationException.class);
        assertThatThrownBy(() -> over(agent).zone(lone)).isInstanceOf(ConfigurationException.class);
        assertThat(agent.requests).isEmpty();
    }

    @Test
    @DisplayName("a chunked 200 response over the socket is read whole")
    void chunkedResponse() throws Exception {
        try (FakeAgent agent = new FakeAgent(dir.resolve("a.sock"))) {
            agent.replyRaw(("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + "9\r\n{\"token\":\r\n"
                            + "8\r\n \"chunk\"\r\n" + "1\r\n}\r\n0\r\n\r\n")
                    .getBytes(StandardCharsets.ISO_8859_1));

            assertThat(AgentTokenSource.builder()
                            .socket(agent.socket())
                            .build()
                            .resourceToken(RESOURCE)
                            .accessToken())
                    .isEqualTo("chunk");
        }
    }

    @Test
    @DisplayName("a Connect error over the socket is an agent error")
    void connectErrorOverSocket() throws Exception {
        try (FakeAgent agent = new FakeAgent(dir.resolve("a.sock"))) {
            agent.replyJson(403, "{\"code\": \"permission_denied\", \"message\": \"declined\"}");

            assertThatThrownBy(() -> AgentTokenSource.builder()
                            .socket(agent.socket())
                            .build()
                            .resourceToken(RESOURCE))
                    .matches(AgentException::isDeclined)
                    .hasMessage("declined");
        }
    }

    // Integration Tests, against the fake agent.

    @Test
    @DisplayName("integration row 1: a token is minted for the requested resource with no application credential")
    void integration1() throws Exception {
        try (FakeAgent agent = new FakeAgent(dir.resolve("a.sock"))) {
            TokenResponse token = AgentTokenSource.builder()
                    .environment(Map.of("KEYCARD_SOCKET", agent.socket().toString()))
                    .build()
                    .resourceToken(RESOURCE);

            assertThat(token.accessToken()).isEqualTo("agent-token");
            assertThat(JSONObjectUtils.parse(agent.requests().get(0).body())).containsEntry("resource", RESOURCE);
        }
    }

    @Test
    @DisplayName("integration row 2: the resource server receives the source's token through the transport")
    void integration2() throws Exception {
        List<String> seen = Collections.synchronizedList(new ArrayList<>());
        HttpServer resource = server(seen, null);
        try (FakeAgent agent = new FakeAgent(dir.resolve("a.sock"))) {
            String origin = origin(resource);
            TransportResponse response = ResourceTransport.builder()
                    .source(AgentTokenSource.builder().socket(agent.socket()).build())
                    .resource(origin)
                    .build()
                    .send(get(origin + "/x", Map.of()));

            assertThat(response.status()).isEqualTo(200);
            assertThat(seen).containsExactly("/x Bearer agent-token");
        } finally {
            resource.stop(0);
        }
    }

    @Test
    @DisplayName("integration row 3: each mint of the same key reaches the agent")
    void integration3() throws Exception {
        try (FakeAgent agent = new FakeAgent(dir.resolve("a.sock"))) {
            AgentTokenSource source =
                    AgentTokenSource.builder().socket(agent.socket()).build();
            source.resourceToken(RESOURCE, List.of("a"));
            source.resourceToken(RESOURCE, List.of("a"));

            assertThat(agent.requests()).hasSize(2);
        }
    }

    @Test
    @DisplayName("integration row 4: a declined prompt is isDeclined")
    void integration4() throws Exception {
        try (FakeAgent agent = new FakeAgent(dir.resolve("a.sock"))) {
            agent.replyJson(403, "{\"code\": \"permission_denied\", \"message\": \"the user declined\"}");

            assertThatThrownBy(() -> AgentTokenSource.builder()
                            .socket(agent.socket())
                            .build()
                            .resourceToken(RESOURCE, List.of("new")))
                    .matches(AgentException::isDeclined);
        }
    }

    @Test
    @DisplayName("integration row 5: an app id naming no application is isApplicationNotFound")
    void integration5() throws Exception {
        try (FakeAgent agent = new FakeAgent(dir.resolve("a.sock"))) {
            agent.replyJson(404, "{\"code\": \"not_found\", \"message\": \"no application nope\"}");

            assertThatThrownBy(() -> AgentTokenSource.builder()
                            .socket(agent.socket())
                            .appId("nope")
                            .build()
                            .resourceToken(RESOURCE))
                    .matches(AgentException::isApplicationNotFound);
        }
    }

    @Test
    @DisplayName("integration row 6: a declared app id travels as appId")
    void integration6() throws Exception {
        try (FakeAgent agent = new FakeAgent(dir.resolve("a.sock"))) {
            AgentTokenSource.builder()
                    .socket(agent.socket())
                    .appId("incident-digest")
                    .build()
                    .resourceToken(RESOURCE);

            assertThat(JSONObjectUtils.parse(agent.requests().get(0).body())).containsEntry("appId", "incident-digest");
        }
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    @DisplayName(
            "integration row 7: the default socket under HOME reaches the agent, with Keycard-Org and Keycard-Zone")
    void integration7() throws Exception {
        Map<String, String> environment = new HashMap<>();
        environment.put("HOME", dir.toString());
        try (FakeAgent agent = new FakeAgent(dir.resolve(".local/state/keycard/run/agent.sock"))) {
            AgentTokenSource.builder()
                    .environment(environment)
                    .org("o-1")
                    .zone("z-1")
                    .build()
                    .resourceToken(RESOURCE);

            assertThat(agent.requests()).hasSize(1);
            assertThat(agent.requests().get(0).headers())
                    .containsEntry("keycard-org", "o-1")
                    .containsEntry("keycard-zone", "z-1");
        }
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    @DisplayName("integration row 8: nothing listening at the default socket names it and suggests keycard agent start")
    void integration8() {
        assertThat(mintFailure(Map.of("HOME", dir.toString())))
                .isInstanceOf(NetworkException.class)
                .hasMessageContaining(
                        dir.resolve(".local/state/keycard/run/agent.sock").toString())
                .hasMessageContaining("keycard agent start");
    }
}
