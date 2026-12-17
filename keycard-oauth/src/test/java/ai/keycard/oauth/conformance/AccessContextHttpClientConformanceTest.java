package ai.keycard.oauth.conformance;

import static ai.keycard.oauth.conformance.CredentialPlacementConformanceTest.token;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import ai.keycard.oauth.AccessContext;
import ai.keycard.oauth.ConfigurationException;
import ai.keycard.oauth.CredentialPlacementException;
import ai.keycard.oauth.CredentialPlacementException.Reason;
import ai.keycard.oauth.OAuthErrorException;
import ai.keycard.oauth.ResourceAccessException;
import ai.keycard.oauth.ResourceAccessException.ErrorType;
import ai.keycard.oauth.TokenResponse;
import ai.keycard.oauth.conformance.ScriptedHttpClient.Reply;
import ai.keycard.oauth.testing.StubZone;
import ai.keycard.oauth.testing.StubZone.StubResponse;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.Authenticator;
import java.net.ConnectException;
import java.net.CookieManager;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandler;
import java.net.http.HttpResponse.BodyHandlers;
import java.net.http.HttpTimeoutException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class AccessContextHttpClientConformanceTest {

    private static final String API = "https://api.example";

    /** The key in rows about secrets: long enough not to occur by chance in a message. */
    private static final String SECRET = "sk-0123";

    private static final String KEY_TYPE = "Keycard-API-Key";

    private static final TokenResponse HEADER_K = apiKey("{\"in\": \"header\", \"name\": \"X-API-Key\"}", "k");
    private static final TokenResponse QUERY_K = apiKey("{\"in\": \"query\", \"name\": \"api_key\"}", "k");
    private static final TokenResponse QUERY_SECRET = apiKey("{\"in\": \"query\", \"name\": \"api_key\"}", SECRET);

    @Test
    @DisplayName("a scheme placement replaces an existing Authorization header")
    void aSchemePlacementReplacesAnExistingAuthorizationHeader() throws Exception {
        ScriptedHttpClient base = ScriptedHttpClient.ok();
        TokenResponse token = apiKey("{\"in\": \"scheme\", \"name\": \"Token\"}", "k");

        send(client(Map.of(API, token), base), get(API + "/x", "Authorization", "Bearer old"));

        assertThat(base.only().headers().allValues("Authorization")).containsExactly("Token k");
    }

    @Test
    @DisplayName("a header placement removes an existing Authorization header")
    void aHeaderPlacementRemovesAnExistingAuthorizationHeader() throws Exception {
        ScriptedHttpClient base = ScriptedHttpClient.ok();

        send(client(Map.of(API, HEADER_K), base), get(API + "/x", "Authorization", "Bearer old"));

        assertThat(base.only().headers().allValues("X-API-Key")).containsExactly("k");
        assertThat(base.only().headers().allValues("Authorization")).isEmpty();
    }

    @Test
    @DisplayName("a query placement removes an existing Authorization header")
    void aQueryPlacementRemovesAnExistingAuthorizationHeader() throws Exception {
        ScriptedHttpClient base = ScriptedHttpClient.ok();

        send(client(Map.of(API, QUERY_K), base), get(API + "/x", "Authorization", "Bearer old"));

        assertThat(base.only().uri()).isEqualTo(URI.create(API + "/x?api_key=k"));
        assertThat(base.only().headers().allValues("Authorization")).isEmpty();
    }

    @Test
    @DisplayName("a header placement replaces a header of the same name in another case")
    void aHeaderPlacementReplacesAHeaderOfTheSameNameInAnotherCase() throws Exception {
        ScriptedHttpClient base = ScriptedHttpClient.ok();

        send(client(Map.of(API, HEADER_K), base), get(API + "/x", "x-api-key", "old"));

        assertThat(base.only().headers().allValues("X-API-Key")).containsExactly("k");
    }

    @Test
    @DisplayName("a query value is form-encoded and appended after the existing parameters")
    void aQueryValueIsFormEncodedAndAppendedAfterTheExistingParameters() throws Exception {
        assertThat(sentUri(apiKey("{\"in\": \"query\", \"name\": \"api_key\"}", "a b&c"), "/mcp?x=1"))
                .hasToString(API + "/mcp?x=1&api_key=a+b%26c");
    }

    @Test
    @DisplayName("every parameter of the placed name is removed; the others keep their order and bytes")
    void everyParameterOfThePlacedNameIsRemovedTheOthersKeepTheirOrderAndBytes() throws Exception {
        assertThat(sentUri(QUERY_K, "/mcp?api_key=old&x=1&api_key=old2&y=%2F"))
                .hasToString(API + "/mcp?x=1&y=%2F&api_key=k");
    }

    @Test
    @DisplayName("names compare form-decoded and with case")
    void namesCompareFormDecodedAndWithCase() throws Exception {
        assertThat(sentUri(QUERY_K, "/mcp?api%5Fkey=old&API_KEY=1")).hasToString(API + "/mcp?API_KEY=1&api_key=k");
    }

    @Test
    @DisplayName("a cookie placement replaces the cookie of that name and goes last")
    void aCookiePlacementReplacesTheCookieOfThatNameAndGoesLast() throws Exception {
        assertThat(sentCookies(List.of("a=1; X-API-KEY=old; b=2"))).containsExactly("a=1; b=2; X-API-KEY=k");
    }

    @Test
    @DisplayName("cookie names compare with case")
    void cookieNamesCompareWithCase() throws Exception {
        assertThat(sentCookies(List.of("x-api-key=1"))).containsExactly("x-api-key=1; X-API-KEY=k");
    }

    @Test
    @DisplayName("two Cookie headers become one")
    void twoCookieHeadersBecomeOne() throws Exception {
        assertThat(sentCookies(List.of("X-API-KEY=a; b=2", "X-API-KEY=c"))).containsExactly("b=2; X-API-KEY=k");
    }

    @Test
    @DisplayName("a Keycard-API-Key token without method fails invalid_method and is not sent")
    void aKeycardAPIKeyTokenWithoutMethodFailsInvalidMethodAndIsNotSent() {
        ScriptedHttpClient base = ScriptedHttpClient.ok();
        TokenResponse token = token("{\"token_type\": \"Keycard-API-Key\", \"access_token\": \"k\"}");

        assertRefused(() -> send(client(Map.of(API, token), base), get(API + "/x")), Reason.INVALID_METHOD, KEY_TYPE);
        assertThat(base.requests()).isEmpty();
    }

    @Test
    @DisplayName("an http resource whose host is not loopback fails invalid_origin and is not sent")
    void anHttpResourceWhoseHostIsNotLoopbackFailsInvalidOriginAndIsNotSent() {
        ScriptedHttpClient base = ScriptedHttpClient.ok();

        assertRefused(
                () -> send(client(Map.of("http://api.example", HEADER_K), base), get("http://api.example/x")),
                Reason.INVALID_ORIGIN,
                KEY_TYPE);
        assertThat(base.requests()).isEmpty();
    }

    @Test
    @DisplayName("resources that are not http or https URLs match nothing; the request is sent unchanged")
    void resourcesThatAreNotHttpOrHttpsURLsMatchNothingTheRequestIsSentUnchanged() throws Exception {
        ScriptedHttpClient base = ScriptedHttpClient.ok();
        HttpRequest request = get(API + "/x", "X-Trace", "1");

        send(client(Map.of("api.example", HEADER_K, "urn:example:api", HEADER_K), base), request);

        assertThat(base.only()).isSameAs(request);
    }

    @Test
    @DisplayName("http resources on localhost, 127.0.0.1 and [::1] get the credential")
    void httpResourcesOnLocalhostAndGetTheCredential() throws Exception {
        ScriptedHttpClient base = ScriptedHttpClient.ok();
        List<String> resources = List.of("http://localhost:8080", "http://127.0.0.1", "http://[::1]:3000");
        AccessContext context = new AccessContext();
        resources.forEach(resource -> context.setToken(resource, HEADER_K));
        HttpClient client = context.httpClientBuilder().baseClient(base).build();

        for (String resource : resources) {
            send(client, get(resource + "/x"));
        }

        assertThat(base.requests())
                .extracting(r -> r.headers().allValues("X-API-Key"))
                .containsExactly(List.of("k"), List.of("k"), List.of("k"));
    }

    @Test
    @DisplayName("loopback is only localhost, 127.0.0.0/8 and ::1: other http hosts fail invalid_origin")
    void loopbackForms() {
        for (String resource :
                List.of("http://[::ffff:127.0.0.1]", "http://10.0.0.1", "http://localhost.example", "http://[::]")) {
            ScriptedHttpClient base = ScriptedHttpClient.ok();
            assertRefused(
                    () -> send(client(Map.of(resource, HEADER_K), base), get(resource + "/x")),
                    Reason.INVALID_ORIGIN,
                    KEY_TYPE);
            assertThat(base.requests()).isEmpty();
        }
    }

    @Test
    @DisplayName("a resource with the default port matches a request without one")
    void aResourceWithTheDefaultPortMatchesARequestWithoutOne() throws Exception {
        assertThat(sentHeader(Map.of("https://api.example:443", HEADER_K), "/mcp"))
                .containsExactly("k");
    }

    @Test
    @DisplayName("a request to another origin is sent unchanged, with the caller's Authorization")
    void aRequestToAnotherOriginIsSentUnchangedWithTheCallerSAuthorization() throws Exception {
        ScriptedHttpClient base = ScriptedHttpClient.ok();
        HttpRequest request = get("https://other.example/x", "Authorization", "Bearer app");

        send(client(Map.of(API, HEADER_K), base), request);

        assertThat(base.only()).isSameAs(request);
        assertThat(base.only().headers().allValues("Authorization")).containsExactly("Bearer app");
    }

    @Test
    @DisplayName("the longest matching resource path wins, on segment boundaries")
    void theLongestMatchingResourcePathWinsOnSegmentBoundaries() throws Exception {
        Map<String, TokenResponse> tokens = Map.of(
                API + "/a", headerToken("ka"),
                API + "/a/b", headerToken("kab"));

        assertThat(sentHeader(tokens, "/a/b/c")).containsExactly("kab");
        assertThat(sentHeader(tokens, "/a/x")).containsExactly("ka");
        assertThat(sentHeader(tokens, "/ab")).isEmpty();
    }

    @Test
    @DisplayName("a resource path with a trailing slash matches the path without it")
    void aResourcePathWithATrailingSlashMatchesThePathWithoutIt() throws Exception {
        Map<String, TokenResponse> tokens = Map.of(API + "/mcp/", HEADER_K);

        assertThat(sentHeader(tokens, "/mcp")).containsExactly("k");
        assertThat(sentHeader(tokens, "/mcp/x")).containsExactly("k");
        assertThat(sentHeader(tokens, "/mcpx")).isEmpty();
    }

    @Test
    @DisplayName("a resource with an empty path or / matches every path")
    void aResourceWithAnEmptyPathOrMatchesEveryPath() throws Exception {
        assertThat(sentHeader(Map.of(API, HEADER_K), "/x")).containsExactly("k");
        assertThat(sentHeader(Map.of(API + "/", HEADER_K), "/x")).containsExactly("k");
    }

    @Test
    @DisplayName("two resources with the same longest path fail ambiguous_resource and nothing is sent")
    void twoResourcesWithTheSameLongestPathFailAmbiguousResourceAndNothingIsSent() {
        ScriptedHttpClient base = ScriptedHttpClient.ok();
        HttpClient client = client(Map.of(API + "/mcp", HEADER_K, API + "/mcp/", HEADER_K), base);

        assertRefused(() -> send(client, get(API + "/mcp/x")), Reason.AMBIGUOUS_RESOURCE, null);
        assertThat(base.requests()).isEmpty();
    }

    @Test
    @DisplayName("a resource with a recorded error fails resource_error and nothing is sent")
    void aResourceWithARecordedErrorFailsResourceErrorAndNothingIsSent() {
        ScriptedHttpClient base = ScriptedHttpClient.ok();
        AccessContext context = new AccessContext();
        context.setResourceError(API, new OAuthErrorException("denied", 400, "{}", "access_denied", null, null));

        assertThatThrownBy(
                        () -> send(context.httpClientBuilder().baseClient(base).build(), get(API + "/x")))
                .isInstanceOfSatisfying(
                        ResourceAccessException.class,
                        e -> assertThat(e.errorType()).isEqualTo(ErrorType.RESOURCE_ERROR));
        assertThat(base.requests()).isEmpty();
    }

    @Test
    @DisplayName("a recorded error fails resource_error before the http origin check, and nothing is sent")
    void aRecordedErrorFailsResourceErrorBeforeTheHttpOriginCheckAndNothingIsSent() {
        ScriptedHttpClient base = ScriptedHttpClient.ok();
        AccessContext context = new AccessContext();
        context.setResourceError(
                "http://api.example", new OAuthErrorException("denied", 400, "{}", "access_denied", null, null));

        assertThatThrownBy(
                        () -> send(context.httpClientBuilder().baseClient(base).build(), get("http://api.example/x")))
                .isInstanceOfSatisfying(
                        ResourceAccessException.class,
                        e -> assertThat(e.errorType()).isEqualTo(ErrorType.RESOURCE_ERROR));
        assertThat(base.requests()).isEmpty();
    }

    @Test
    @DisplayName("a global error fails every request with global_error, under a resource or not")
    void aGlobalErrorFailsEveryRequestWithGlobalErrorUnderAResourceOrNot() {
        ScriptedHttpClient base = ScriptedHttpClient.ok();
        AccessContext context = new AccessContext();
        context.setError(new OAuthErrorException("down", 503, "{}", "temporarily_unavailable", null, null));
        HttpClient client = context.httpClientBuilder().baseClient(base).build();

        for (String url : List.of(API + "/x", "https://other.example/x")) {
            assertThatThrownBy(() -> send(client, get(url)))
                    .isInstanceOfSatisfying(
                            ResourceAccessException.class,
                            e -> assertThat(e.errorType()).isEqualTo(ErrorType.GLOBAL_ERROR));
        }
        assertThat(base.requests()).isEmpty();
    }

    @Test
    @DisplayName("the client uses a token set after it was created")
    void theClientUsesATokenSetAfterItWasCreated() throws Exception {
        ScriptedHttpClient base = ScriptedHttpClient.ok();
        AccessContext context = new AccessContext(Map.of(API, HEADER_K));
        HttpClient client = context.httpClientBuilder().baseClient(base).build();
        context.setToken(API, headerToken("new"));

        send(client, get(API + "/x"));

        assertThat(base.only().headers().allValues("X-API-Key")).containsExactly("new");
    }

    @Test
    @DisplayName("a token replaced during a redirect is placed alone on the next hop")
    void tokenReplacedBetweenHops() throws Exception {
        AccessContext context =
                new AccessContext(Map.of(API, apiKey("{\"in\": \"scheme\", \"name\": \"Token\"}", "k1")));
        ScriptedHttpClient base = new ScriptedHttpClient(request -> {
            if (request.uri().getPath().equals("/old")) {
                context.setToken(API, headerToken("k2"));
                return Reply.redirect("/mcp");
            }
            return Reply.ok();
        });

        send(context.httpClientBuilder().baseClient(base).build(), get(API + "/old"));

        assertThat(base.requests()).hasSize(2);
        assertThat(base.requests().get(0).headers().map())
                .containsOnlyKeys("Authorization")
                .containsEntry("Authorization", List.of("Token k1"));
        assertThat(base.requests().get(1).headers().map())
                .containsOnlyKeys("X-API-Key")
                .containsEntry("X-API-Key", List.of("k2"));
    }

    @Test
    @DisplayName("a connect failure over the JDK client holds neither the key nor the parameter name")
    void aConnectFailureOverTheJDKClientHoldsNeitherTheKeyNorTheParameterName() throws Exception {
        int port;
        try (ServerSocket socket = new ServerSocket(0)) {
            port = socket.getLocalPort();
        }
        String resource = "http://127.0.0.1:" + port;
        HttpClient client = new AccessContext(Map.of(resource, QUERY_SECRET)).httpClient();

        assertThatThrownBy(() -> send(client, get(resource + "/mcp")))
                .isInstanceOf(IOException.class)
                .satisfies(e -> assertNoSecretInChain(e));
    }

    /**
     * A base client's failure for a request to {@code API/mcp}, and what the caller gets: an
     * exception of {@code type} whose message is withheld, or the same exception unchanged.
     */
    record BaseFailure(
            String name,
            TokenResponse token,
            Function<HttpRequest, Exception> failure,
            Class<? extends Exception> type,
            boolean withheld) {}

    @Test
    @DisplayName("a base client's failure that holds the key or the URL is withheld, naming only the origin")
    void aBaseClientSFailureThatHoldsTheKeyOrTheURLIsWithheldNamingOnlyTheOrigin() {
        TokenResponse bearer = token("{\"token_type\": \"Bearer\", \"access_token\": \"" + SECRET + "\"}");
        TokenResponse header = headerToken(SECRET);
        List<BaseFailure> cases = List.of(
                new BaseFailure(
                        "the URL as sent",
                        QUERY_SECRET,
                        request -> new ConnectException("could not connect to " + request.uri()),
                        ConnectException.class,
                        true),
                new BaseFailure(
                        "the URL with the default port",
                        QUERY_SECRET,
                        request -> new ConnectException("could not connect to " + API + ":443/mcp?api_key=" + SECRET),
                        ConnectException.class,
                        true),
                new BaseFailure(
                        "the bare key of a Bearer token",
                        bearer,
                        request -> new ConnectException("refused credential " + SECRET),
                        ConnectException.class,
                        true),
                new BaseFailure(
                        "the URL in a cause",
                        QUERY_SECRET,
                        request -> (ConnectException) new ConnectException("connect failed")
                                .initCause(new IOException("to " + request.uri())),
                        ConnectException.class,
                        true),
                new BaseFailure(
                        "a connect timeout",
                        QUERY_SECRET,
                        request -> new HttpConnectTimeoutException("timed out: " + request.uri()),
                        HttpConnectTimeoutException.class,
                        true),
                new BaseFailure(
                        "a request timeout",
                        QUERY_SECRET,
                        request -> new HttpTimeoutException("timed out: " + request.uri()),
                        HttpTimeoutException.class,
                        true),
                new BaseFailure(
                        "another I/O failure",
                        header,
                        request -> new IOException("header " + SECRET + " refused"),
                        IOException.class,
                        true),
                new BaseFailure(
                        "a header credential and a message without it",
                        header,
                        request -> new IOException("reset to " + request.uri()),
                        IOException.class,
                        false),
                new BaseFailure(
                        "an unchecked I/O failure",
                        QUERY_SECRET,
                        request -> new UncheckedIOException(new ConnectException("to " + request.uri())),
                        UncheckedIOException.class,
                        true),
                new BaseFailure(
                        "an illegal argument",
                        QUERY_SECRET,
                        request -> new IllegalArgumentException("bad request " + request.uri()),
                        IllegalArgumentException.class,
                        true),
                new BaseFailure(
                        "an illegal state",
                        bearer,
                        request -> new IllegalStateException("closed with " + SECRET),
                        IllegalStateException.class,
                        true),
                new BaseFailure(
                        "another unchecked failure",
                        QUERY_SECRET,
                        request -> new UnsupportedOperationException("unsupported " + request.uri()),
                        RuntimeException.class,
                        true),
                new BaseFailure(
                        "a header credential and an unchecked message without it",
                        header,
                        request -> new IllegalStateException("closed " + request.uri()),
                        IllegalStateException.class,
                        false));
        for (BaseFailure c : cases) {
            List<Exception> thrown = new ArrayList<>();
            ScriptedHttpClient base = new ScriptedHttpClient(request -> {
                Exception failure = c.failure().apply(request);
                thrown.add(failure);
                if (failure instanceof IOException io) {
                    throw io;
                }
                throw (RuntimeException) failure;
            });

            Throwable caught = catchThrowable(() -> send(client(Map.of(API, c.token()), base), get(API + "/mcp")));

            assertThat(base.only().uri().getRawQuery())
                    .as(c.name())
                    .isEqualTo(c.token() == QUERY_SECRET ? "api_key=" + SECRET : null);
            if (c.token() != QUERY_SECRET) {
                assertThat(base.only().headers().firstValue(c.token() == bearer ? "Authorization" : "X-API-Key"))
                        .as(c.name())
                        .isPresent();
            }
            if (!c.withheld()) {
                assertThat(caught).as(c.name()).isSameAs(thrown.get(0));
                continue;
            }
            String withheld =
                    "the request to " + API + " failed; the error message is withheld because it held the credential";
            assertThat(caught)
                    .as(c.name())
                    .isExactlyInstanceOf(c.type())
                    .hasMessage(withheld)
                    .satisfies(e -> assertNoSecretInChain(e));
            if (caught instanceof UncheckedIOException) {
                assertThat(caught.getCause())
                        .as(c.name())
                        .isExactlyInstanceOf(ConnectException.class)
                        .hasMessage(withheld)
                        .hasNoCause();
            } else {
                assertThat(caught).as(c.name()).hasNoCause();
            }
        }
    }

    @Test
    @DisplayName("a redirect to another origin fails redirect_refused, naming the host and not the URL")
    void aRedirectToAnotherOriginFailsRedirectRefusedNamingTheHostAndNotTheURL() {
        for (String hop :
                List.of("https://other.example/mcp", "http://api.example/mcp", "https://api.example:8443/mcp")) {
            ScriptedHttpClient base = new ScriptedHttpClient(request -> Reply.redirect(hop));
            URI target = URI.create(hop);

            assertThatThrownBy(() -> send(client(Map.of(API, HEADER_K), base), get(API + "/mcp")))
                    .isInstanceOfSatisfying(CredentialPlacementException.class, e -> {
                        assertThat(e.reason()).isEqualTo(Reason.REDIRECT_REFUSED);
                        assertThat(e.tokenType()).isEqualTo(KEY_TYPE);
                        assertThat(e.getMessage()).contains(target.getHost()).doesNotContain(hop);
                    });
            assertThat(base.requests()).hasSize(1);
        }
    }

    @Test
    @DisplayName("a refused redirect's message does not hold the query credential")
    void aRefusedRedirectSMessageDoesNotHoldTheQueryCredential() {
        ScriptedHttpClient base =
                new ScriptedHttpClient(request -> Reply.redirect("https://other.example/mcp?api_key=" + SECRET));

        assertThatThrownBy(() -> send(client(Map.of(API, QUERY_SECRET), base), get(API + "/mcp")))
                .isInstanceOfSatisfying(CredentialPlacementException.class, e -> {
                    assertThat(e.reason()).isEqualTo(Reason.REDIRECT_REFUSED);
                    assertThat(e.tokenType()).isEqualTo(KEY_TYPE);
                    assertThat(e.getMessage()).doesNotContain(SECRET);
                });
        assertThat(base.only().uri().getRawQuery()).isEqualTo("api_key=" + SECRET);
    }

    @Test
    @DisplayName("a redirect to the same origin with an explicit default port keeps one credential header")
    void aRedirectToTheSameOriginWithAnExplicitDefaultPortKeepsOneCredentialHeader() throws Exception {
        ScriptedHttpClient base = redirecting(Map.of("/old", "https://api.example:443/mcp"));

        send(client(Map.of(API, HEADER_K), base), get(API + "/old"));

        assertThat(base.requests()).hasSize(2);
        assertThat(base.requests().get(1).headers().allValues("X-API-Key")).containsExactly("k");
    }

    @Test
    @DisplayName("a query credential is placed again on a same-resource hop")
    void aQueryCredentialIsPlacedAgainOnASameResourceHop() throws Exception {
        ScriptedHttpClient base = redirecting(Map.of("/old", "/mcp"));

        send(client(Map.of(API, QUERY_K), base), get(API + "/old"));

        assertThat(base.requests().get(1).uri()).hasToString(API + "/mcp?api_key=k");
    }

    @Test
    @DisplayName("allow_redirect is called for each hop, and the second hop is refused")
    void allowRedirectIsCalledForEachHopAndTheSecondHopIsRefused() {
        ScriptedHttpClient base = redirecting(Map.of("/a", "/b", "/b", "https://other.example/c"));
        List<List<URI>> calls = new ArrayList<>();
        HttpClient client = new AccessContext(Map.of(API, HEADER_K))
                .httpClientBuilder()
                .baseClient(base)
                .allowRedirect((from, to) -> {
                    calls.add(List.of(from, to));
                    return ai.keycard.oauth.TokenPresentation.defaultAllowRedirect(from, to);
                })
                .build();

        assertRefused(() -> send(client, get(API + "/a")), Reason.REDIRECT_REFUSED, KEY_TYPE);
        assertThat(calls)
                .containsExactly(
                        List.of(URI.create(API + "/a"), URI.create(API + "/b")),
                        List.of(URI.create(API + "/b"), URI.create("https://other.example/c")));
        assertThat(base.requests())
                .extracting(HttpRequest::uri)
                .containsExactly(URI.create(API + "/a"), URI.create(API + "/b"));
    }

    @Test
    @DisplayName("an allow_redirect that refuses every hop refuses a same-origin redirect")
    void anAllowRedirectThatRefusesEveryHopRefusesASameOriginRedirect() {
        ScriptedHttpClient base = redirecting(Map.of("/mcp", "/other"));
        HttpClient client = new AccessContext(Map.of(API, HEADER_K))
                .httpClientBuilder()
                .baseClient(base)
                .allowRedirect((from, to) -> false)
                .build();

        assertRefused(() -> send(client, get(API + "/mcp")), Reason.REDIRECT_REFUSED, KEY_TYPE);
        assertThat(base.requests()).hasSize(1);
    }

    @Test
    @DisplayName("an allowed hop to another origin has every placed field removed")
    void anAllowedHopToAnotherOriginHasEveryPlacedFieldRemoved() throws Exception {
        TokenResponse token =
                token("{\"token_type\": \"Keycard-Password\", \"username\": \"u\", \"access_token\": \"p\","
                        + " \"method\": {\"username\": {\"in\": \"header\", \"name\": \"X-User\"},"
                        + " \"password\": {\"in\": \"query\", \"name\": \"pw\"}}}");
        ScriptedHttpClient base = redirecting(Map.of("/mcp", "https://other.example/mcp?pw=x"));

        send(allowAll(Map.of(API, token), base), get(API + "/mcp"));

        HttpRequest hop = base.requests().get(1);
        assertThat(hop.uri()).hasToString("https://other.example/mcp");
        assertThat(hop.headers().allValues("X-User")).isEmpty();
    }

    @Test
    @DisplayName("a hop under another resource does not get either resource's credential")
    void aHopUnderAnotherResourceDoesNotGetEitherResourceSCredential() throws Exception {
        ScriptedHttpClient base = redirecting(Map.of("/a/1", "/b/2"));

        send(client(Map.of(API + "/a", headerToken("ka"), API + "/b", headerToken("kb")), base), get(API + "/a/1"));

        assertThat(base.requests().get(1).uri()).hasToString(API + "/b/2");
        assertThat(base.requests().get(1).headers().allValues("X-API-Key")).isEmpty();
    }

    @Test
    @DisplayName("a request sent without the credential does not gain one on a redirect")
    void aRequestSentWithoutTheCredentialDoesNotGainOneOnARedirect() throws Exception {
        ScriptedHttpClient base = redirecting(Map.of("https://other.example/x", API + "/x"));

        send(client(Map.of(API, HEADER_K), base), get("https://other.example/x"));

        assertThat(base.requests()).hasSize(2);
        assertThat(base.requests().get(1).uri()).hasToString(API + "/x");
        assertThat(base.requests().get(1).headers().allValues("X-API-Key")).isEmpty();
    }

    @Test
    @DisplayName("once a hop leaves the resource, a later hop back under it does not get the credential")
    void onceAHopLeavesTheResourceALaterHopBackUnderItDoesNotGetTheCredential() throws Exception {
        ScriptedHttpClient base = redirecting(Map.of("/a/1", "/public", "/public", "/a/admin"));

        send(client(Map.of(API + "/a", HEADER_K), base), get(API + "/a/1"));

        assertThat(base.requests())
                .extracting(r -> r.headers().allValues("X-API-Key"))
                .containsExactly(List.of("k"), List.of(), List.of());
    }

    @Test
    @DisplayName("a chain that leaves the origin and comes back does not get the credential")
    void aChainThatLeavesTheOriginAndComesBackDoesNotGetTheCredential() throws Exception {
        ScriptedHttpClient base =
                redirecting(Map.of("/a/1", "https://other.example/x", "https://other.example/x", API + "/a/2"));

        send(allowAll(Map.of(API, HEADER_K), base), get(API + "/a/1"));

        assertThat(base.requests())
                .extracting(HttpRequest::uri)
                .containsExactly(
                        URI.create(API + "/a/1"), URI.create("https://other.example/x"), URI.create(API + "/a/2"));
        assertThat(base.requests())
                .extracting(r -> r.headers().allValues("X-API-Key"))
                .containsExactly(List.of("k"), List.of(), List.of());
    }

    @Test
    @DisplayName("a hop that leaves the resource has neither the placed header nor the caller's Authorization")
    void aHopThatLeavesTheResourceHasNeitherThePlacedHeaderNorTheCallerSAuthorization() throws Exception {
        ScriptedHttpClient base = redirecting(Map.of("/a/1", "/public"));

        send(client(Map.of(API + "/a", HEADER_K), base), get(API + "/a/1", "Authorization", "Bearer app"));

        assertThat(base.requests()).hasSize(2);
        HttpRequest hop = base.requests().get(1);
        assertThat(hop.uri()).hasToString(API + "/public");
        assertThat(hop.headers().map()).doesNotContainKeys("X-API-Key", "Authorization");
    }

    @Test
    @DisplayName("an unmatched request keeps Authorization only on the first hop")
    void anUnmatchedRequestKeepsAuthorizationOnlyOnTheFirstHop() throws Exception {
        ScriptedHttpClient base =
                redirecting(Map.of("https://other.example/x", "/y", "https://other.example/y", API + "/z"));
        HttpRequest request = HttpRequest.newBuilder(URI.create("https://other.example/x"))
                .header("Authorization", "Bearer app")
                .header("authorization", "Bearer another")
                .build();

        HttpResponse<String> response = send(client(Map.of(API, HEADER_K), base), request);

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(base.requests())
                .extracting(HttpRequest::uri)
                .containsExactly(request.uri(), URI.create("https://other.example/y"), URI.create(API + "/z"));
        assertThat(base.requests().get(0)).isSameAs(request);
        assertThat(base.requests().get(0).headers().allValues("Authorization"))
                .containsExactly("Bearer app", "Bearer another");
        assertThat(base.requests().subList(1, 3))
                .allSatisfy(hop -> assertThat(hop.headers().map()).doesNotContainKeys("Authorization", "X-API-Key"));
    }

    @Test
    @DisplayName("allow_redirect gets both URLs without placed query parameters")
    void allowRedirectUrlsLeaveOutPlacedQuery() throws Exception {
        ScriptedHttpClient base = redirecting(Map.of("/a", "/b?api_key=other&x=1"));
        List<List<URI>> calls = new ArrayList<>();
        HttpClient client = new AccessContext(Map.of(API, QUERY_K))
                .httpClientBuilder()
                .baseClient(base)
                .allowRedirect((from, to) -> {
                    calls.add(List.of(from, to));
                    return true;
                })
                .build();

        send(client, get(API + "/a"));

        assertThat(calls).containsExactly(List.of(URI.create(API + "/a"), URI.create(API + "/b?x=1")));
        assertThat(base.requests())
                .extracting(HttpRequest::uri)
                .containsExactly(URI.create(API + "/a?api_key=k"), URI.create(API + "/b?x=1&api_key=k"));
    }

    @Test
    @DisplayName("placed query parameters are removed from Location, and a refusal does not hold the key")
    void placedQueryParametersAreRemovedFromLocationAndARefusalDoesNotHoldTheKey() throws Exception {
        String location = "https://other.example/mcp?api_key=" + SECRET + "&x=1";
        ScriptedHttpClient allowed = redirecting(Map.of("/mcp", location));

        send(allowAll(Map.of(API, QUERY_SECRET), allowed), get(API + "/mcp"));

        assertThat(allowed.requests().get(1).uri()).hasToString("https://other.example/mcp?x=1");

        ScriptedHttpClient refused = redirecting(Map.of("/mcp", location));
        assertThatThrownBy(() -> send(client(Map.of(API, QUERY_SECRET), refused), get(API + "/mcp")))
                .isInstanceOfSatisfying(CredentialPlacementException.class, e -> {
                    assertThat(e.reason()).isEqualTo(Reason.REDIRECT_REFUSED);
                    assertThat(e.tokenType()).isEqualTo(KEY_TYPE);
                    assertNoSecretInChain(e);
                });
        assertThat(refused.only().uri().getRawQuery()).isEqualTo("api_key=" + SECRET);
    }

    @Test
    @DisplayName("a path with a dot segment, encoded or not, fails invalid_path and is not sent")
    void aPathWithADotSegmentEncodedOrNotFailsInvalidPathAndIsNotSent() {
        assertInvalidPath("/a/%2e%2e/b/x", "/a/../b/x", "/a/%2E/x", "/a/./x");
    }

    @Test
    @DisplayName("an encoded slash after an encoded dot segment fails invalid_path")
    void anEncodedSlashAfterAnEncodedDotSegmentFailsInvalidPath() {
        assertInvalidPath("/a/%2e%2e%2fb/x", "/a/%2E%2E%2Fb/x");
    }

    @Test
    @DisplayName("..b is not a dot segment")
    void bIsNotADotSegment() throws Exception {
        assertThat(sentHeader(Map.of(API + "/a", HEADER_K), "/a/..b/x")).containsExactly("k");
    }

    @Test
    @DisplayName("an encoded slash stays encoded in the path sent")
    void anEncodedSlashStaysEncodedInThePathSent() throws Exception {
        ScriptedHttpClient base = ScriptedHttpClient.ok();

        send(client(Map.of(API + "/api/v4", HEADER_K), base), get(API + "/api/v4/projects/group%2Fproject"));

        assertThat(base.only().uri().getRawPath()).isEqualTo("/api/v4/projects/group%2Fproject");
        assertThat(base.only().headers().allValues("X-API-Key")).containsExactly("k");
    }

    @Test
    @DisplayName("escape hex digits compare without case, and %2F is not a segment boundary")
    void escapeHexDigitsCompareWithoutCaseAndFIsNotASegmentBoundary() throws Exception {
        Map<String, TokenResponse> tokens = Map.of(API + "/api/v4/projects/team%2Fapp", HEADER_K);

        assertThat(sentHeader(tokens, "/api/v4/projects/team%2fapp/issues")).containsExactly("k");
        assertThat(sentHeader(tokens, "/api/v4/projects/team%2Fapp%2Fsub/issues"))
                .isEmpty();
    }

    @Test
    @DisplayName("%2F does not end a resource path segment")
    void fDoesNotEndAResourcePathSegment() throws Exception {
        assertThat(sentHeader(Map.of(API + "/api/v4/groups/team", HEADER_K), "/api/v4/groups/team%2Fsub/projects"))
                .isEmpty();
    }

    @Test
    @DisplayName("escapes of unreserved characters are decoded before comparing")
    void escapesOfUnreservedCharactersAreDecodedBeforeComparing() throws Exception {
        assertThat(sentHeader(Map.of(API + "/%7Euser", HEADER_K), "/~user/x")).containsExactly("k");
    }

    @Test
    @DisplayName("a hop with a dot segment fails invalid_path and is not sent")
    void aHopWithADotSegmentFailsInvalidPathAndIsNotSent() {
        ScriptedHttpClient base = redirecting(Map.of("/a", "/a/%2e%2e/b"));

        assertRefused(() -> send(client(Map.of(API, HEADER_K), base), get(API + "/a")), Reason.INVALID_PATH, KEY_TYPE);
        assertThat(base.requests()).hasSize(1);
    }

    @Test
    @DisplayName("the client sends the request and 10 hops, then fails too_many_redirects")
    void theClientSendsTheRequestAndHopsThenFailsTooManyRedirects() {
        ScriptedHttpClient base = redirecting(Map.of("/a", "/a"));

        assertRefused(
                () -> send(client(Map.of(API, HEADER_K), base), get(API + "/a")), Reason.TOO_MANY_REDIRECTS, KEY_TYPE);
        assertThat(base.requests()).hasSize(11);
    }

    @Test
    @DisplayName("the client works when handed to code that knows only HttpClient")
    void theClientWorksWhenHandedToCodeThatKnowsOnlyHttpClient() throws Exception {
        ScriptedHttpClient base = ScriptedHttpClient.ok();
        HttpClient client = client(Map.of(API, HEADER_K), base);

        assertThat(fetchWith(client, URI.create(API + "/x"))).isEqualTo(200);
        assertThat(base.only().headers().allValues("X-API-Key")).containsExactly("k");
    }

    @Test
    @DisplayName("sendAsync follows the same rules: a refused hop fails the future and is not sent")
    void sendAsyncRefusesLikeSend() {
        ScriptedHttpClient base = redirecting(Map.of("/a", "https://other.example/a"));
        HttpClient client = client(Map.of(API, HEADER_K), base);

        assertThatThrownBy(() -> client.sendAsync(get(API + "/a"), BodyHandlers.ofString())
                        .join())
                .isInstanceOf(CompletionException.class)
                .cause()
                .isInstanceOfSatisfying(
                        CredentialPlacementException.class,
                        e -> assertThat(e.reason()).isEqualTo(Reason.REDIRECT_REFUSED));
        assertThat(base.requests()).hasSize(1);
    }

    /**
     * A {@code sendAsync} cancelled after {@code answered} hops have been answered, over a base
     * whose futures honor {@code cancel} or ignore it.
     */
    record AsyncCancel(String name, ScriptedHttpClient.Async async, int answered, int sent) {}

    @Test
    @DisplayName("cancelling sendAsync cancels the hop in flight and does not send another hop")
    void sendAsyncCancel() {
        List<AsyncCancel> cases = List.of(
                new AsyncCancel("during the first hop", ScriptedHttpClient.Async.HELD, 0, 1),
                new AsyncCancel("during the redirect hop", ScriptedHttpClient.Async.HELD, 1, 2),
                new AsyncCancel(
                        "over a base that ignores cancel, a redirect that arrives after is not followed",
                        ScriptedHttpClient.Async.HELD_UNCANCELLABLE,
                        0,
                        1));
        for (AsyncCancel c : cases) {
            ScriptedHttpClient base = redirecting(Map.of("/a", "/b")).async(c.async());
            CompletableFuture<HttpResponse<String>> result =
                    client(Map.of(API, HEADER_K), base).sendAsync(get(API + "/a"), BodyHandlers.ofString());
            for (int i = 0; i < c.answered(); i++) {
                base.held().get(i).answer().run();
            }

            assertThat(result.cancel(true)).as(c.name()).isTrue();
            base.held().forEach(held -> held.answer().run());

            assertThat(base.requests()).as(c.name()).hasSize(c.sent());
            CompletableFuture<?> last = base.held().get(c.sent() - 1).future();
            assertThat(last.isCancelled()).as(c.name()).isEqualTo(c.async() == ScriptedHttpClient.Async.HELD);
            assertThat(result).as(c.name()).isCancelled();
        }
    }

    @Test
    @DisplayName("sendAsync places the credential on each hop and returns the last response")
    void sendAsyncFollowsRedirects() {
        ScriptedHttpClient base = redirecting(Map.of("/old", "/mcp"));

        HttpResponse<String> response = client(Map.of(API, QUERY_K), base)
                .sendAsync(get(API + "/old"), BodyHandlers.ofString())
                .join();

        assertThat(response.body()).isEqualTo("ok");
        assertThat(base.requests())
                .extracting(HttpRequest::uri)
                .containsExactly(URI.create(API + "/old?api_key=k"), URI.create(API + "/mcp?api_key=k"));
    }

    @Test
    @DisplayName("the response, its request and earlier responses leave out the placed fields")
    void responseLeavesOutPlacedFields() throws Exception {
        ScriptedHttpClient base = redirecting(Map.of("/old", "/mcp"));

        HttpResponse<String> response = send(client(Map.of(API, QUERY_SECRET), base), get(API + "/old"));

        assertThat(response.body()).isEqualTo("ok");
        assertThat(response.uri()).hasToString(API + "/mcp");
        assertThat(response.request().uri()).hasToString(API + "/mcp");
        assertThat(response.toString()).doesNotContain(SECRET);
        HttpResponse<String> previous = response.previousResponse().orElseThrow();
        assertThat(previous.statusCode()).isEqualTo(302);
        assertThat(previous.body()).isNull();
        assertThat(previous.uri()).hasToString(API + "/old");
        assertThat(previous.headers().allValues("Location")).containsExactly("/mcp");
        assertThat(previous.previousResponse()).isEmpty();
    }

    /**
     * A request with a query credential over the JDK client: its path, the server's {@code
     * Location} for {@code /start}, and the URL of each response from the first to the last.
     */
    record QueryResponse(String name, String path, String location, List<String> uris, int status) {}

    /**
     * The JDK client keeps the URL it sent in its response. Every response, request, earlier
     * response and printed form the caller can reach must leave out the query credential.
     */
    @Test
    @DisplayName("over the JDK client, no response the caller gets holds a query credential")
    void responsesOmitQueryCredential() throws Exception {
        List<QueryResponse> cases = List.of(
                new QueryResponse("a plain 200", "/a/x?y=1", "/unused", List.of("/a/x?y=1"), 200),
                new QueryResponse(
                        "a followed redirect",
                        "/start",
                        "/a/x?api_key=" + SECRET + "&y=1",
                        List.of("/start", "/a/x?y=1"),
                        200),
                new QueryResponse(
                        "a redirect returned without being followed",
                        "/start",
                        "/a b?api_key=" + SECRET + "&y=1",
                        List.of("/start"),
                        302));
        for (QueryResponse c : cases) {
            for (boolean async : List.of(false, true)) {
                String label = c.name() + (async ? ", sendAsync" : ", send");
                try (RawHttpServer server = new RawHttpServer(c.location())) {
                    HttpClient client = new AccessContext(Map.of(server.origin(), QUERY_SECRET)).httpClient();
                    HttpRequest request = get(server.origin() + c.path());

                    HttpResponse<String> response = async
                            ? client.sendAsync(request, BodyHandlers.ofString()).join()
                            : send(client, request);

                    assertThat(server.heads())
                            .as(label)
                            .extracting(RawHttpServer.Head::target)
                            .allSatisfy(target -> assertThat(target).contains("api_key=" + SECRET));
                    assertThat(response.statusCode()).as(label).isEqualTo(c.status());
                    List<String> uris = new ArrayList<>();
                    for (HttpResponse<String> r = response;
                            r != null;
                            r = r.previousResponse().orElse(null)) {
                        uris.add(0, r.uri().toString().substring(server.origin().length()));
                        assertThat(r.request().uri()).as(label).isEqualTo(r.uri());
                        assertThat(r.toString()).as(label).doesNotContain(SECRET, "api_key");
                        assertThat(r.request().toString()).as(label).doesNotContain(SECRET, "api_key");
                        assertThat(r.headers().map().toString()).as(label).doesNotContain(SECRET, "api_key");
                    }
                    assertThat(uris).as(label).isEqualTo(c.uris());
                }
            }
        }
    }

    @Test
    @DisplayName(
            "a redirect that is not followed has placed parameters removed from Location, for the body handler too")
    void unfollowedRedirectLocationIsScrubbed() throws Exception {
        ScriptedHttpClient base = new ScriptedHttpClient(
                request -> new Reply(300, Map.of("Location", List.of(API + "/choice?api_key=" + SECRET)), "pick"));
        List<String> handlerSaw = new ArrayList<>();

        HttpResponse<String> response = client(Map.of(API, QUERY_SECRET), base).send(get(API + "/mcp"), info -> {
            handlerSaw.addAll(info.headers().allValues("Location"));
            handlerSaw.add(info.statusCode() + " " + info.version());
            return BodyHandlers.ofString().apply(info);
        });

        assertThat(response.body()).isEqualTo("pick");
        assertThat(response.version()).isEqualTo(HttpClient.Version.HTTP_1_1);
        assertThat(response.sslSession()).isEmpty();
        assertThat(response.headers().allValues("Location")).containsExactly(API + "/choice");
        assertThat(handlerSaw).containsExactly(API + "/choice", "300 HTTP_1_1");
    }

    @Test
    @DisplayName("a push promise handler gets the initiating request without the placed fields")
    void pushPromiseHandlerSeesNoCredential() {
        ScriptedHttpClient base = ScriptedHttpClient.ok();
        List<HttpRequest> initiating = new ArrayList<>();

        client(Map.of(API, QUERY_SECRET), base)
                .sendAsync(
                        get(API + "/mcp"),
                        BodyHandlers.ofString(),
                        (request, push, acceptor) -> initiating.add(request))
                .join();

        assertThat(base.only().uri().getRawQuery()).isEqualTo("api_key=" + SECRET);
        assertThat(initiating).extracting(HttpRequest::uri).containsExactly(URI.create(API + "/mcp"));
    }

    @Test
    @DisplayName("Location resolves by RFC 3986: a query-only reference keeps the path, and dot segments are removed")
    void locationResolvesByRfc3986() throws Exception {
        ScriptedHttpClient query = new ScriptedHttpClient(
                request -> request.uri().getRawQuery() == null ? Reply.redirect("?y=1") : Reply.ok());

        send(client(Map.of(API + "/a/b", HEADER_K), query), get(API + "/a/b"));

        assertThat(query.requests())
                .extracting(HttpRequest::uri)
                .containsExactly(URI.create(API + "/a/b"), URI.create(API + "/a/b?y=1"));
        assertThat(query.requests().get(1).headers().allValues("X-API-Key")).containsExactly("k");

        ScriptedHttpClient dots = new ScriptedHttpClient(
                request -> request.uri().getRawPath().equals("/a/x") ? Reply.redirect("/a/../b/y") : Reply.ok());

        send(client(Map.of(API, HEADER_K), dots), get(API + "/a/x"));

        assertThat(dots.requests())
                .extracting(HttpRequest::uri)
                .containsExactly(URI.create(API + "/a/x"), URI.create(API + "/b/y"));
    }

    @Test
    @DisplayName("redirects follow RFC 9110: 303 and a POST's 301 or 302 become GET, 307 and 308 keep the method")
    void redirectMethods() throws Exception {
        for (int status : List.of(301, 302, 303, 307, 308)) {
            ScriptedHttpClient base =
                    new ScriptedHttpClient(request -> request.uri().getPath().equals("/post")
                            ? new Reply(status, Map.of("Location", List.of("/next")), "")
                            : Reply.ok());
            HttpRequest post = HttpRequest.newBuilder(URI.create(API + "/post"))
                    .POST(HttpRequest.BodyPublishers.ofString("body"))
                    .build();

            send(client(Map.of(API, HEADER_K), base), post);

            HttpRequest hop = base.requests().get(1);
            assertThat(hop.method()).as("status %d", status).isEqualTo(status >= 307 ? "POST" : "GET");
            assertThat(hop.bodyPublisher()
                            .map(HttpRequest.BodyPublisher::contentLength)
                            .orElse(0L))
                    .as("status %d", status)
                    .isEqualTo(status >= 307 ? 4L : 0L);
        }
    }

    @Test
    @DisplayName("a hop to another origin drops the caller's Authorization and Cookie headers")
    void crossOriginHopDropsCallerCredentials() throws Exception {
        ScriptedHttpClient base = redirecting(Map.of("https://other.example/x", "https://third.example/y"));
        HttpRequest request = HttpRequest.newBuilder(URI.create("https://other.example/x"))
                .header("Authorization", "Bearer app")
                .header("Cookie", "session=1")
                .header("X-Trace", "1")
                .build();

        send(client(Map.of(API, HEADER_K), base), request);

        HttpRequest hop = base.requests().get(1);
        assertThat(hop.headers().map()).containsOnlyKeys("X-Trace");
    }

    @Test
    @DisplayName(
            "like Redirect.NORMAL, a redirect from https to http, or to another scheme, is returned without being followed")
    void schemeChangesFollowRedirectNormal() throws Exception {
        for (String location : List.of("http://other.example/x", "ftp://other.example/x")) {
            ScriptedHttpClient base = redirecting(Map.of("https://other.example/x", location));

            HttpResponse<String> response = send(client(Map.of(API, HEADER_K), base), get("https://other.example/x"));

            assertThat(response.statusCode()).as(location).isEqualTo(302);
            assertThat(response.body()).as(location).isEqualTo("moved");
            assertThat(base.requests()).as(location).hasSize(1);
        }
        ScriptedHttpClient upgrade = redirecting(Map.of("http://other.example/x", "https://other.example/x"));

        send(client(Map.of(API, HEADER_K), upgrade), get("http://other.example/x"));

        assertThat(upgrade.requests())
                .extracting(HttpRequest::uri)
                .containsExactly(URI.create("http://other.example/x"), URI.create("https://other.example/x"));
    }

    /**
     * A 302 to {@code location} from a request with the credential, and what happens to its body:
     * how many times the caller's handler gets it, and how many times its subscription is
     * cancelled.
     */
    record RedirectBody(String location, boolean allowAll, boolean refused, int handed, int cancelled) {}

    @Test
    @DisplayName("a refused redirect's body is discarded, or cancelled when the caller's handler has it")
    void refusedRedirectReleasesBody() {
        List<RedirectBody> cases = List.of(
                // A hop the client would follow: its body is discarded before the caller sees it.
                new RedirectBody("https://other.example/mcp", false, true, 0, 0),
                // The client returns a scheme change without following it. The caller's handler
                // gets the body, and the refusal cancels it.
                new RedirectBody("http://api.example/mcp", false, true, 1, 1),
                new RedirectBody("ftp://api.example/mcp", false, true, 1, 1),
                // Allowed and returned: the caller owns the body.
                new RedirectBody("http://api.example/mcp", true, false, 1, 0));
        for (RedirectBody c : cases) {
            for (boolean async : List.of(false, true)) {
                String label = c + (async ? " sendAsync" : " send");
                ScriptedHttpClient base = new ScriptedHttpClient(request -> Reply.redirect(c.location()));
                HttpClient client =
                        c.allowAll() ? allowAll(Map.of(API, HEADER_K), base) : client(Map.of(API, HEADER_K), base);
                AtomicInteger handed = new AtomicInteger();
                BodyHandler<InputStream> handler = info -> {
                    handed.incrementAndGet();
                    return BodyHandlers.ofInputStream().apply(info);
                };
                ThrowingCallable call = async
                        ? () -> client.sendAsync(get(API + "/mcp"), handler).join()
                        : () -> client.send(get(API + "/mcp"), handler);

                Throwable thrown = catchThrowable(call);
                if (thrown instanceof CompletionException) {
                    thrown = thrown.getCause();
                }

                if (c.refused()) {
                    assertThat(thrown)
                            .as(label)
                            .isInstanceOfSatisfying(
                                    CredentialPlacementException.class,
                                    e -> assertThat(e.reason()).isEqualTo(Reason.REDIRECT_REFUSED));
                } else {
                    assertThat(thrown).as(label).isNull();
                }
                assertThat(handed).as(label).hasValue(c.handed());
                assertThat(base.cancels()).as(label).isEqualTo(c.cancelled());
            }
        }
    }

    @Test
    @DisplayName("a base client that follows redirects is a configuration error")
    void baseClientMustNotFollowRedirects() {
        ScriptedHttpClient base = new ScriptedHttpClient(request -> Reply.ok(), HttpClient.Redirect.NORMAL);

        assertThatThrownBy(() ->
                        new AccessContext().httpClientBuilder().baseClient(base).build())
                .isInstanceOf(ConfigurationException.class);
    }

    @Test
    @DisplayName("Credential Placement, Applying to a request: a base client with a cookie handler is refused")
    void baseClientMustNotHaveCookieHandler() {
        HttpClient base =
                HttpClient.newBuilder().cookieHandler(new CookieManager()).build();

        assertThatThrownBy(() ->
                        new AccessContext().httpClientBuilder().baseClient(base).build())
                .isInstanceOf(ConfigurationException.class)
                .hasMessageContaining("cookie handler");
    }

    @Test
    @DisplayName("Credential Placement, Applying to a request: a base client with an authenticator is refused")
    void baseClientMustNotHaveAuthenticator() {
        HttpClient base =
                HttpClient.newBuilder().authenticator(new Authenticator() {}).build();

        assertThatThrownBy(() ->
                        new AccessContext().httpClientBuilder().baseClient(base).build())
                .isInstanceOf(ConfigurationException.class)
                .hasMessageContaining("authenticator");
    }

    @Test
    @DisplayName("a header the JDK client refuses to set fails invalid_method and is not sent")
    void jdkRestrictedHeader() {
        ScriptedHttpClient base = ScriptedHttpClient.ok();
        HttpClient client = new AccessContext(Map.of(API, apiKey("{\"in\": \"header\", \"name\": \"Host\"}", "k")))
                .httpClientBuilder()
                .baseClient(base)
                .allowHeader(name -> true)
                .build();

        assertRefused(() -> send(client, get(API + "/x")), Reason.INVALID_METHOD, KEY_TYPE);
        assertThat(base.requests()).isEmpty();
    }

    @Test
    @DisplayName("over the JDK client, a loopback resource gets the credential on the request and a redirect hop")
    void endToEndOverJdkClient() throws Exception {
        try (StubZone server = StubZone.start()) {
            server.respond("GET", "/old", new StubResponse(302, Map.of("Location", "/mcp"), ""));
            server.respond("GET", "/mcp", StubResponse.json(200, "{}"));
            TokenResponse token = apiKey("{\"in\": \"cookie\", \"name\": \"sid\"}", "k");
            HttpClient client = new AccessContext(Map.of(server.issuer().toString(), token)).httpClient();

            HttpResponse<String> response = send(
                    client,
                    HttpRequest.newBuilder(server.url("/old?x=1"))
                            .header("Cookie", "a=1")
                            .build());

            assertThat(response.statusCode()).isEqualTo(200);
            assertThat(server.requests())
                    .extracting(StubZone.RecordedRequest::path)
                    .containsExactly("/old", "/mcp");
            assertThat(server.requests())
                    .extracting(r -> r.headers().get("cookie"))
                    .containsExactly(List.of("a=1; sid=k"), List.of("a=1; sid=k"));
        }
    }

    /**
     * What the JDK client does with a URL string: send {@code target} with the credential, refuse
     * it with {@code invalid_path}, fail to parse it, or, for a {@code Location}, return the
     * redirect without following it.
     */
    enum WireOutcome {
        SENT,
        INVALID_PATH,
        NOT_A_URI,
        RETURNED
    }

    /**
     * One URL string and its outcome. In {@code raw}, {@code {O}} is the server's origin and
     * {@code {P}} its port. {@code target} is the request target the server read.
     */
    record Wire(String raw, WireOutcome outcome, @Nullable String target) {

        @Override
        public String toString() {
            return raw.replace("\t", "<TAB>")
                    .replace("\n", "<LF>")
                    .replace("\r", "<CR>")
                    .replace("\u0001", "<0x01>");
        }
    }

    /**
     * The dot-segment check reads {@link URI#getRawPath()}, and the JDK client writes that same
     * string as the request target. The server reads the bytes on the socket, so a row fails if
     * the two ever differ. The rows use {@code http} on loopback; {@link URI} parses {@code https}
     * URLs the same way.
     */
    @Test
    @DisplayName("over the JDK client, a request URL is sent as checked, refused with invalid_path, or not a URI")
    void requestUrlOnTheWire() throws Exception {
        List<Wire> rows = List.of(
                new Wire("{O}/a/x", WireOutcome.SENT, "/a/x"),
                new Wire("{O}/a/../b/x", WireOutcome.INVALID_PATH, null),
                new Wire("{O}//a/../b", WireOutcome.INVALID_PATH, null),
                new Wire("{O}/a\\..\\b/x", WireOutcome.NOT_A_URI, null),
                new Wire("{O}/a/%zz/../b", WireOutcome.NOT_A_URI, null),
                new Wire("{O}/a/x?%zz=1", WireOutcome.NOT_A_URI, null),
                new Wire("{O}/a/.\t./b/x", WireOutcome.NOT_A_URI, null),
                new Wire("{O}/a/.\n./b/x", WireOutcome.NOT_A_URI, null),
                new Wire("{O}/a/.\r./b/x", WireOutcome.NOT_A_URI, null),
                new Wire(" {O}/a/../b/x", WireOutcome.NOT_A_URI, null),
                new Wire("\u0001{O}/a/../b/x", WireOutcome.NOT_A_URI, null),
                new Wire("http:\\\\127.0.0.1:{P}\\a\\..\\b", WireOutcome.NOT_A_URI, null),
                new Wire("http:127.0.0.1:{P}/a/../b", WireOutcome.NOT_A_URI, null),
                new Wire("http:/127.0.0.1:{P}/a/../b", WireOutcome.NOT_A_URI, null),
                new Wire("http:///127.0.0.1:{P}/a/../b", WireOutcome.NOT_A_URI, null),
                new Wire("http://u:p@127.0.0.1:{P}/a/../b", WireOutcome.INVALID_PATH, null),
                new Wire("http://u:p@127.0.0.1:{P}/a/x", WireOutcome.SENT, "/a/x"),
                new Wire("HTTP://127.0.0.1:{P}/a/../b", WireOutcome.INVALID_PATH, null),
                new Wire("HTTP://127.0.0.1:{P}/a/x", WireOutcome.SENT, "/a/x"),
                new Wire("{O}/a/.%2e/b", WireOutcome.INVALID_PATH, null),
                new Wire("{O}/a/%2E./b", WireOutcome.INVALID_PATH, null),
                new Wire("{O}/a/%2e%2e%2fb", WireOutcome.INVALID_PATH, null),
                new Wire("{O}/a/x?q=/../", WireOutcome.SENT, "/a/x?q=/../"),
                new Wire("{O}/a/..x", WireOutcome.SENT, "/a/..x"),
                new Wire("{O}/a/%252e%252e/b", WireOutcome.SENT, "/a/%252e%252e/b"),
                new Wire("{O}/a/x#/../", WireOutcome.SENT, "/a/x"));
        for (Wire row : rows) {
            try (RawHttpServer server = new RawHttpServer("/unused")) {
                String url = row.raw().replace("{O}", server.origin()).replace("{P}", Integer.toString(server.port()));
                HttpClient client = new AccessContext(Map.of(server.origin() + "/a", HEADER_K)).httpClient();

                Throwable thrown = catchThrowable(() ->
                        send(client, HttpRequest.newBuilder(URI.create(url)).build()));

                assertWire(row, thrown, server.heads(), 0);
            }
        }
    }

    /**
     * A {@code Location} goes through the JDK client's header parser, then RFC 3986 resolution.
     * A resolved hop has no literal dot segment, so only an encoded one is
     * refused. A value that is not a URI reference is returned unfollowed.
     */
    @Test
    @DisplayName("over the JDK client, a Location is followed as resolved, refused with invalid_path, or returned")
    void locationOnTheWire() throws Exception {
        List<Wire> rows = List.of(
                new Wire("/a/2", WireOutcome.SENT, "/a/2"),
                new Wire("2", WireOutcome.SENT, "/2"),
                new Wire("../b/2", WireOutcome.SENT, "/b/2"),
                new Wire("/a/../b/x", WireOutcome.SENT, "/b/x"),
                new Wire("/a\\..\\b/x", WireOutcome.RETURNED, null),
                new Wire("/a/.\t./b/x", WireOutcome.RETURNED, null),
                new Wire("/a/.\r./b/x", WireOutcome.RETURNED, null),
                // A bare LF ends the header line, so the Location is /a/.
                new Wire("/a/.\n./b/x", WireOutcome.SENT, "/a/"),
                // The JDK client trims spaces and control characters around a header value.
                new Wire(" /a/../b/x", WireOutcome.SENT, "/b/x"),
                new Wire("\u0001/a/../b/x", WireOutcome.SENT, "/b/x"),
                new Wire("http:\\\\127.0.0.1:{P}\\a\\..\\b", WireOutcome.RETURNED, null),
                new Wire("\\\\127.0.0.1:{P}/a/x", WireOutcome.RETURNED, null),
                new Wire("http:127.0.0.1:{P}/a/../b", WireOutcome.RETURNED, null),
                new Wire("http:/127.0.0.1:{P}/a/../b", WireOutcome.RETURNED, null),
                new Wire("http:///127.0.0.1:{P}/a/../b", WireOutcome.RETURNED, null),
                new Wire("http://u:p@127.0.0.1:{P}/a/../b", WireOutcome.SENT, "/b"),
                new Wire("HTTP://127.0.0.1:{P}/a/x", WireOutcome.SENT, "/a/x"),
                new Wire("//127.0.0.1:{P}/a/x", WireOutcome.SENT, "/a/x"),
                new Wire("/a/.%2e/b", WireOutcome.INVALID_PATH, null),
                new Wire("/a/%2E./b", WireOutcome.INVALID_PATH, null),
                new Wire("/a/x?q=/../", WireOutcome.SENT, "/a/x?q=/../"),
                new Wire("/a/..x", WireOutcome.SENT, "/a/..x"),
                new Wire("/a/%252e%252e/b", WireOutcome.SENT, "/a/%252e%252e/b"));
        for (Wire row : rows) {
            try (RawHttpServer server = new RawHttpServer(row.raw())) {
                HttpClient client = new AccessContext(Map.of(server.origin(), HEADER_K)).httpClient();

                Throwable thrown = catchThrowable(() -> {
                    HttpResponse<String> response = send(client, get(server.origin() + "/start"));
                    assertThat(response.statusCode())
                            .as(row.toString())
                            .isEqualTo(row.outcome() == WireOutcome.RETURNED ? 302 : 200);
                });

                assertWire(row, thrown, server.heads(), 1);
            }
        }
    }

    /** Checks one {@link Wire} row against what the server read after the first {@code before} requests. */
    private static void assertWire(Wire row, @Nullable Throwable thrown, List<RawHttpServer.Head> heads, int before) {
        String label = row.toString();
        List<RawHttpServer.Head> sent = heads.subList(before, heads.size());
        switch (row.outcome()) {
            case SENT -> {
                assertThat(thrown).as(label).isNull();
                assertThat(sent).as(label).hasSize(1);
                assertThat(sent.get(0).target()).as(label).isEqualTo(row.target());
                assertThat(sent.get(0).hasHeader("X-API-Key")).as(label).isTrue();
            }
            case INVALID_PATH -> {
                assertThat(thrown)
                        .as(label)
                        .isInstanceOfSatisfying(
                                CredentialPlacementException.class,
                                e -> assertThat(e.reason()).isEqualTo(Reason.INVALID_PATH));
                assertThat(sent).as(label).isEmpty();
            }
            case NOT_A_URI -> {
                assertThat(thrown).as(label).isExactlyInstanceOf(IllegalArgumentException.class);
                assertThat(sent).as(label).isEmpty();
            }
            case RETURNED -> {
                assertThat(thrown).as(label).isNull();
                assertThat(sent).as(label).isEmpty();
            }
        }
    }

    /** A cookie placement on {@code /a}, a request with {@code cookies}, and a redirect to {@code /public}. */
    record CookieHop(String name, List<String> cookies, List<String> sent, List<String> hop) {}

    @Test
    @DisplayName("a hop that leaves the resource has the placed cookie removed, and no Cookie header when none is left")
    void hopRemovesPlacedCookie() throws Exception {
        List<CookieHop> cases = List.of(
                new CookieHop("only the placed cookie", List.of(), List.of("sid=k"), List.of()),
                new CookieHop("another cookie", List.of("a=1"), List.of("a=1; sid=k"), List.of("a=1")),
                new CookieHop(
                        "an empty pair and a cookie without =",
                        List.of("a=1;; flag"),
                        List.of("a=1; flag; sid=k"),
                        List.of("a=1; flag")));
        for (CookieHop c : cases) {
            ScriptedHttpClient base = redirecting(Map.of("/a/1", "/public"));
            HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(API + "/a/1"));
            c.cookies().forEach(cookie -> request.header("Cookie", cookie));

            send(
                    client(Map.of(API + "/a", apiKey("{\"in\": \"cookie\", \"name\": \"sid\"}", "k")), base),
                    request.build());

            assertThat(base.requests()).as(c.name()).hasSize(2);
            assertThat(base.requests().get(0).headers().allValues("Cookie"))
                    .as(c.name())
                    .isEqualTo(c.sent());
            assertThat(base.requests().get(1).headers().allValues("Cookie"))
                    .as(c.name())
                    .isEqualTo(c.hop());
        }
    }

    @Test
    @DisplayName("a header placement keeps the caller's Cookie header")
    void headerPlacementKeepsCookies() throws Exception {
        ScriptedHttpClient base = ScriptedHttpClient.ok();

        send(client(Map.of(API, HEADER_K), base), get(API + "/x", "Cookie", "a=1"));

        assertThat(base.only().headers().allValues("Cookie")).containsExactly("a=1");
        assertThat(base.only().headers().allValues("X-API-Key")).containsExactly("k");
    }

    /** A 302 with these response headers, and the headers the caller gets. */
    record UnusableLocation(Map<String, List<String>> sent, Map<String, List<String>> returned) {}

    @Test
    @DisplayName("a redirect without a Location, or whose Location is not a URI, is returned without placed parameters")
    void redirectWithoutUsableLocation() throws Exception {
        List<UnusableLocation> cases = List.of(
                new UnusableLocation(Map.of(), Map.of()),
                new UnusableLocation(
                        Map.of("Location", List.of("/a b?api_key=x&y=1")), Map.of("Location", List.of("/a b?y=1"))));
        for (UnusableLocation c : cases) {
            ScriptedHttpClient base = new ScriptedHttpClient(request -> new Reply(302, c.sent(), "moved"));

            HttpResponse<String> response = send(client(Map.of(API, QUERY_K), base), get(API + "/x"));

            assertThat(response.statusCode()).as(c.toString()).isEqualTo(302);
            assertThat(response.headers().map()).as(c.toString()).isEqualTo(c.returned());
            assertThat(base.requests()).as(c.toString()).hasSize(1);
        }
    }

    @Test
    @DisplayName("sendAsync fails the future, without sending, when the first request is refused")
    void sendAsyncRefusesFirstRequest() {
        ScriptedHttpClient base = ScriptedHttpClient.ok();

        CompletableFuture<HttpResponse<String>> result =
                client(Map.of(API, HEADER_K), base).sendAsync(get(API + "/a/%2e%2e/x"), BodyHandlers.ofString());

        assertThat(result).isCompletedExceptionally();
        assertThatThrownBy(result::join)
                .cause()
                .isInstanceOfSatisfying(
                        CredentialPlacementException.class,
                        e -> assertThat(e.reason()).isEqualTo(Reason.INVALID_PATH));
        assertThat(base.requests()).isEmpty();
    }

    /**
     * A base client's {@code sendAsync} failure for a request to {@code API/mcp}, and the cause the
     * caller's future fails with: an exception of {@code type} whose message is withheld, or the
     * same exception when {@code type} is null.
     */
    record AsyncFailure(
            String name,
            Function<HttpRequest, Exception> failure,
            @Nullable Class<? extends Exception> type) {}

    @Test
    @DisplayName("sendAsync withholds a base failure that holds the credential, and passes other failures through")
    void sendAsyncBaseFailures() {
        List<AsyncFailure> cases = List.of(
                new AsyncFailure(
                        "an I/O failure with the URL",
                        request -> new ConnectException("could not connect to " + request.uri()),
                        ConnectException.class),
                new AsyncFailure(
                        "an unchecked failure with the URL",
                        request -> new IllegalStateException("closed: " + request.uri()),
                        IllegalStateException.class),
                new AsyncFailure("an unchecked failure", request -> new IllegalStateException("closed"), null));
        for (ScriptedHttpClient.Async async : List.of(
                ScriptedHttpClient.Async.IMMEDIATE,
                ScriptedHttpClient.Async.DEPENDENT,
                ScriptedHttpClient.Async.THROWING)) {
            for (String path : List.of("/mcp", "/old")) {
                for (AsyncFailure c : cases) {
                    String label = c.name() + ", " + async + ", " + path;
                    List<Exception> thrown = new ArrayList<>();
                    ScriptedHttpClient base = new ScriptedHttpClient(request -> {
                                if (request.uri().getPath().equals("/old")) {
                                    return Reply.redirect("/mcp");
                                }
                                Exception failure = c.failure().apply(request);
                                thrown.add(failure);
                                if (failure instanceof IOException io) {
                                    throw io;
                                }
                                throw (RuntimeException) failure;
                            })
                            .async(async);

                    CompletableFuture<HttpResponse<String>> result =
                            client(Map.of(API, QUERY_SECRET), base).sendAsync(get(API + path), BodyHandlers.ofString());

                    assertThat(result).as(label).isCompletedExceptionally();
                    Throwable cause = catchThrowable(result::join).getCause();
                    assertThat(base.requests().get(base.requests().size() - 1).uri())
                            .as(label)
                            .hasToString(API + "/mcp?api_key=" + SECRET);
                    if (c.type() == null) {
                        assertThat(cause).as(label).isSameAs(thrown.get(0));
                    } else {
                        assertThat(cause)
                                .as(label)
                                .isExactlyInstanceOf(c.type())
                                .hasMessage("the request to " + API
                                        + " failed; the error message is withheld because it held the credential")
                                .hasNoCause();
                    }
                }
            }
        }
    }

    @Test
    @DisplayName("the client reports the base client's settings, and Redirect.NORMAL")
    void reportsBaseSettings() throws Exception {
        java.util.concurrent.Executor executor = Runnable::run;
        HttpClient base = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(java.time.Duration.ofSeconds(3))
                .proxy(java.net.ProxySelector.of(null))
                .executor(executor)
                .version(HttpClient.Version.HTTP_1_1)
                .build();

        HttpClient client =
                new AccessContext().httpClientBuilder().baseClient(base).build();

        assertThat(client.followRedirects()).isEqualTo(HttpClient.Redirect.NORMAL);
        assertThat(client.cookieHandler()).isEmpty();
        assertThat(client.authenticator()).isEmpty();
        assertThat(client.executor()).containsSame(executor);
        assertThat(client.connectTimeout()).isEqualTo(base.connectTimeout());
        assertThat(client.proxy()).isEqualTo(base.proxy());
        assertThat(client.sslContext()).isSameAs(base.sslContext());
        assertThat(client.sslParameters().getProtocols())
                .isEqualTo(base.sslParameters().getProtocols());
        assertThat(client.version()).isEqualTo(HttpClient.Version.HTTP_1_1);
        assertThat(client.toString()).startsWith("CredentialHttpClient[");
    }

    private static int fetchWith(HttpClient client, URI uri) throws IOException, InterruptedException {
        return client.send(HttpRequest.newBuilder(uri).build(), BodyHandlers.discarding())
                .statusCode();
    }

    private static void assertInvalidPath(String... paths) {
        ScriptedHttpClient base = ScriptedHttpClient.ok();
        HttpClient client = client(Map.of(API + "/a", HEADER_K, API + "/b", HEADER_K), base);
        for (String path : paths) {
            assertRefused(() -> send(client, get(API + path)), Reason.INVALID_PATH, null);
        }
        assertThat(base.requests()).isEmpty();
    }

    /**
     * Checks the exception's class, reason and token type. A refusal about a token names its type
     * first in the message.
     */
    private static void assertRefused(ThrowingCallable call, Reason reason, @Nullable String tokenType) {
        Throwable thrown = catchThrowable(call);
        assertThat(thrown).isExactlyInstanceOf(CredentialPlacementException.class);
        CredentialPlacementException e = (CredentialPlacementException) thrown;
        assertThat(e.reason()).isEqualTo(reason);
        assertThat(e.retryable()).isFalse();
        assertThat(e.tokenType()).isEqualTo(tokenType);
        if (tokenType != null) {
            assertThat(e.getMessage()).startsWith("\"" + tokenType + "\": ");
        }
    }

    private static void assertNoSecretInChain(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            assertThat(String.valueOf(t.getMessage())).doesNotContain(SECRET, "api_key");
            assertThat(t.toString()).doesNotContain(SECRET, "api_key");
        }
    }

    private static URI sentUri(TokenResponse token, String pathAndQuery) throws Exception {
        ScriptedHttpClient base = ScriptedHttpClient.ok();
        send(client(Map.of(API, token), base), get(API + pathAndQuery));
        return base.only().uri();
    }

    private static List<String> sentCookies(List<String> cookies) throws Exception {
        ScriptedHttpClient base = ScriptedHttpClient.ok();
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(API + "/x"));
        cookies.forEach(cookie -> request.header("Cookie", cookie));
        send(client(Map.of(API, apiKey("{\"in\": \"cookie\", \"name\": \"X-API-KEY\"}", "k")), base), request.build());
        return base.only().headers().allValues("Cookie");
    }

    private static List<String> sentHeader(Map<String, TokenResponse> tokens, String path) throws Exception {
        ScriptedHttpClient base = ScriptedHttpClient.ok();
        send(client(tokens, base), get(API + path));
        return base.only().headers().allValues("X-API-Key");
    }

    /**
     * A base that answers 302 with the {@code Location} in {@code redirects} and 200 to any other
     * request. A key is a URL without its query, or a path on {@code api.example}.
     */
    private static ScriptedHttpClient redirecting(Map<String, String> redirects) {
        return new ScriptedHttpClient(request -> {
            URI uri = request.uri();
            String url = uri.getScheme() + "://" + uri.getRawAuthority() + uri.getRawPath();
            String location = redirects.get(url);
            if (location == null && url.startsWith(API + "/")) {
                location = redirects.get(uri.getRawPath());
            }
            return location == null ? Reply.ok() : Reply.redirect(location);
        });
    }

    private static HttpClient client(Map<String, TokenResponse> tokens, HttpClient base) {
        return new AccessContext(tokens).httpClientBuilder().baseClient(base).build();
    }

    private static HttpClient allowAll(Map<String, TokenResponse> tokens, HttpClient base) {
        return new AccessContext(tokens)
                .httpClientBuilder()
                .baseClient(base)
                .allowRedirect((from, to) -> true)
                .build();
    }

    private static HttpResponse<String> send(HttpClient client, HttpRequest request)
            throws IOException, InterruptedException {
        return client.send(request, BodyHandlers.ofString());
    }

    private static HttpRequest get(String url, String... headers) {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(url));
        for (int i = 0; i < headers.length; i += 2) {
            builder.header(headers[i], headers[i + 1]);
        }
        return builder.build();
    }

    private static TokenResponse headerToken(String key) {
        return apiKey("{\"in\": \"header\", \"name\": \"X-API-Key\"}", key);
    }

    private static TokenResponse apiKey(String method, String key) {
        return token(
                "{\"token_type\": \"Keycard-API-Key\", \"access_token\": \"" + key + "\", \"method\": " + method + "}");
    }
}
