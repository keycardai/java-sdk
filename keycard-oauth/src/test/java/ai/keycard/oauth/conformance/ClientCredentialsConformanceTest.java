package ai.keycard.oauth.conformance;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import ai.keycard.oauth.AuthorizationServerMetadata;
import ai.keycard.oauth.ClientAuthentication;
import ai.keycard.oauth.ClientCredentialsClient;
import ai.keycard.oauth.ClientCredentialsRequest;
import ai.keycard.oauth.ClientSecret;
import ai.keycard.oauth.ConfigurationException;
import ai.keycard.oauth.Credential;
import ai.keycard.oauth.HttpStatusException;
import ai.keycard.oauth.KeycardHttpTransport;
import ai.keycard.oauth.NetworkException;
import ai.keycard.oauth.OAuthErrorException;
import ai.keycard.oauth.OAuthProtocolException;
import ai.keycard.oauth.TokenExchangeRequest;
import ai.keycard.oauth.TokenResponse;
import ai.keycard.oauth.TokenTypes;
import ai.keycard.oauth.TransportResponse;
import ai.keycard.oauth.WorkloadIdentity;
import ai.keycard.oauth.testing.StubZone;
import ai.keycard.oauth.testing.StubZone.StubResponse;
import ai.keycard.oauth.testing.TestClock;
import java.net.ConnectException;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** client-credentials.md (spec-version 4), Unit Tests table. */
class ClientCredentialsConformanceTest {

    private static final String TOKEN_JSON =
            "{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"expires_in\":3600,\"scope\":\"read write\"}";

    private final TestClock clock = TestClock.start();

    private static final URI SUPPLIED_ISSUER = URI.create("https://issuer.example");
    private static final URI SUPPLIED_ENDPOINT = URI.create("https://endpoint.example/custom");

    private static AuthorizationServerMetadata suppliedMetadata(URI endpoint) {
        return new AuthorizationServerMetadata(
                SUPPLIED_ISSUER,
                endpoint,
                null,
                null,
                null,
                null,
                null,
                null,
                List.of(),
                List.of(),
                List.of(),
                Map.of());
    }

    @Test
    @DisplayName("row 13: supplied metadata bypasses discovery and selects the credential issuer")
    void suppliedMetadataAuthenticates() {
        URI withSlash = URI.create(SUPPLIED_ISSUER + "/");
        for (boolean explicitIssuer : List.of(false, true)) {
            URI expectedIssuer = explicitIssuer ? withSlash : SUPPLIED_ISSUER;
            AtomicInteger postCount = new AtomicInteger();
            var builder =
                    explicitIssuer ? ClientCredentialsClient.builder(withSlash) : ClientCredentialsClient.builder();
            builder.metadata(suppliedMetadata(SUPPLIED_ENDPOINT))
                    .transport(request -> {
                        postCount.incrementAndGet();
                        assertThat(request.method()).isEqualTo("POST");
                        assertThat(request.uri()).isEqualTo(SUPPLIED_ENDPOINT);
                        return new TransportResponse(200, Map.of(), TOKEN_JSON);
                    })
                    .clientAuthenticator((issuer, endpoint) -> {
                        assertThat(issuer).isEqualTo(expectedIssuer);
                        assertThat(endpoint).isEqualTo(SUPPLIED_ENDPOINT);
                        return new ClientAuthentication(Map.of(), Map.of("client_assertion", "assertion"));
                    })
                    .build()
                    .requestToken();
            assertThat(postCount).hasValue(1);
        }
    }

    @Test
    @DisplayName("row 14: mismatched issuers are configuration errors")
    void suppliedIssuerMismatch() {
        assertThatThrownBy(() -> ClientCredentialsClient.builder(URI.create("https://other.example"))
                        .metadata(suppliedMetadata(SUPPLIED_ENDPOINT))
                        .build())
                .isInstanceOf(ConfigurationException.class);
    }

    @Test
    @DisplayName("row 15: supplied metadata must have a token endpoint")
    void suppliedEndpointMissing() {
        assertThatThrownBy(() -> ClientCredentialsClient.builder()
                        .metadata(suppliedMetadata(null))
                        .build())
                .isInstanceOf(ConfigurationException.class);
    }

    @Test
    @DisplayName("row 16: issuer-only clients discover once within the TTL")
    void issuerOnlyCachesDiscovery() {
        List<String> calls = new ArrayList<>();
        var client = ClientCredentialsClient.builder(SUPPLIED_ISSUER)
                .credential(ClientSecret.of("client", "secret"))
                .transport(request -> {
                    calls.add(request.method());
                    if ("GET".equals(request.method())) {
                        return new TransportResponse(
                                200,
                                Map.of(),
                                "{\"issuer\":\"" + SUPPLIED_ISSUER + "\",\"token_endpoint\":\"" + SUPPLIED_ENDPOINT
                                        + "\"}");
                    }
                    assertThat(request.uri()).isEqualTo(SUPPLIED_ENDPOINT);
                    return new TransportResponse(200, Map.of(), TOKEN_JSON);
                })
                .build();
        client.requestToken();
        client.requestToken();
        assertThat(calls).containsExactly("GET", "POST", "POST");
    }

    @Test
    @DisplayName("row 17: rejects an insecure supplied token endpoint")
    void suppliedEndpointInsecure() {
        assertThatThrownBy(() -> ClientCredentialsClient.builder()
                        .metadata(suppliedMetadata(URI.create("http://endpoint.example/custom")))
                        .build())
                .isInstanceOf(ConfigurationException.class);
    }

    @Test
    @DisplayName("row 17a: posts to a supplied loopback HTTP endpoint")
    void suppliedLoopbackEndpoint() {
        URI endpoint = URI.create("http://127.0.0.1/custom");
        List<URI> calls = new ArrayList<>();
        ClientCredentialsClient.builder()
                .metadata(suppliedMetadata(endpoint))
                .credential(ClientSecret.of("client", "secret"))
                .transport(request -> {
                    calls.add(request.uri());
                    assertThat(request.method()).isEqualTo("POST");
                    return new TransportResponse(200, Map.of(), TOKEN_JSON);
                })
                .build()
                .requestToken();
        assertThat(calls).containsExactly(endpoint);
    }

    @Test
    @DisplayName("row 17b: surfaces a token redirect as a typed HTTP error")
    void suppliedRedirectIsHttpError() {
        List<URI> calls = new ArrayList<>();
        var client = ClientCredentialsClient.builder()
                .metadata(suppliedMetadata(SUPPLIED_ENDPOINT))
                .credential(ClientSecret.of("client", "secret"))
                .transport(request -> {
                    calls.add(request.uri());
                    return new TransportResponse(
                            302,
                            Map.of("Location", List.of("https://other.example/token")),
                            "{\"error\":\"invalid_request\"}");
                })
                .build();
        assertThatThrownBy(() -> client.requestToken())
                .isExactlyInstanceOf(HttpStatusException.class)
                .satisfies(error ->
                        assertThat(((HttpStatusException) error).status()).isEqualTo(302));
        assertThat(calls).containsExactly(SUPPLIED_ENDPOINT);
    }

    @Test
    @DisplayName("row 1: a request with a scope sends grant_type=client_credentials and scope")
    void row1() {
        try (StubZone zone = zone()) {
            client(zone)
                    .requestToken(ClientCredentialsRequest.builder()
                            .scope("read write")
                            .build());

            StubZone.RecordedRequest request =
                    zone.requests(StubZone.TOKEN_PATH).get(0);
            assertThat(request.method()).isEqualTo("POST");
            assertThat(request.header("Content-Type")).isEqualTo("application/x-www-form-urlencoded");
            assertThat(request.formParams())
                    .containsEntry("grant_type", List.of("client_credentials"))
                    .containsEntry("scope", List.of("read write"))
                    .doesNotContainKeys("resource", "client_assertion", "client_assertion_type");
        }
    }

    @Test
    @DisplayName("row 2: a resource is form-encoded in the body")
    void row2() {
        try (StubZone zone = zone()) {
            client(zone)
                    .requestToken(ClientCredentialsRequest.builder()
                            .resource(URI.create("https://api.example.com/v1?x=1"))
                            .build());

            assertThat(zone.requests(StubZone.TOKEN_PATH).get(0).formParams())
                    .containsEntry("resource", List.of("https://api.example.com/v1?x=1"));
        }
    }

    @Test
    @DisplayName("row 3: a shared-secret client sends an HTTP Basic Authorization header")
    void row3() {
        try (StubZone zone = zone()) {
            client(zone).requestToken();

            StubZone.RecordedRequest request =
                    zone.requests(StubZone.TOKEN_PATH).get(0);
            assertThat(request.header("Authorization"))
                    .isEqualTo("Basic " + ClientSecretConformanceTest.basic("cc-client", "cc-secret"));
            assertThat(request.formParams()).doesNotContainKeys("client_id", "client_secret");
        }
    }

    @Test
    @DisplayName("row 4: client_assertion and client_assertion_type are form-encoded in the body")
    void row4() {
        try (StubZone zone = zone()) {
            ClientCredentialsClient.builder(zone.issuer())
                    .build()
                    .requestToken(ClientCredentialsRequest.builder()
                            .clientAssertion("eyJ.assertion.sig", TokenTypes.JWT_BEARER_ASSERTION)
                            .build());

            StubZone.RecordedRequest request =
                    zone.requests(StubZone.TOKEN_PATH).get(0);
            assertThat(request.formParams())
                    .containsEntry("client_assertion", List.of("eyJ.assertion.sig"))
                    .containsEntry("client_assertion_type", List.of(TokenTypes.JWT_BEARER_ASSERTION));
            assertThat(request.header("Authorization")).isNull();
        }
    }

    @Test
    @DisplayName("row 4a: client_assertion, client_assertion_type and client_id are form-encoded; no Basic")
    void row4a() {
        try (StubZone zone = zone()) {
            client(zone)
                    .requestToken(ClientCredentialsRequest.builder()
                            .clientAssertion("eyJ.assertion.sig", TokenTypes.JWT_BEARER_ASSERTION)
                            .clientId("app-cred-1")
                            .build());

            StubZone.RecordedRequest request =
                    zone.requests(StubZone.TOKEN_PATH).get(0);
            assertThat(request.formParams())
                    .containsEntry("client_assertion", List.of("eyJ.assertion.sig"))
                    .containsEntry("client_assertion_type", List.of(TokenTypes.JWT_BEARER_ASSERTION))
                    .containsEntry("client_id", List.of("app-cred-1"));
            assertThat(request.header("Authorization")).isNull();
        }
    }

    @Test
    @DisplayName("row 4a: client_id without client_assertion is a configuration error before any request")
    void row4aWithoutAssertion() {
        try (StubZone zone = zone()) {
            assertThatThrownBy(() -> ClientCredentialsRequest.builder()
                            .clientId("app-cred-1")
                            .build())
                    .isInstanceOf(ConfigurationException.class);
            assertThat(zone.requests()).isEmpty();
        }
    }

    @Test
    @DisplayName("row 4a: an empty client_id is a configuration error before any request")
    void row4aEmptyClientId() {
        try (StubZone zone = zone()) {
            assertThatThrownBy(() -> ClientCredentialsRequest.builder()
                            .clientAssertion("eyJ.assertion.sig", TokenTypes.JWT_BEARER_ASSERTION)
                            .clientId("")
                            .build())
                    .isExactlyInstanceOf(ConfigurationException.class)
                    .hasMessage("clientId must not be empty");
            assertThat(zone.requests()).isEmpty();
        }
    }

    @Test
    @DisplayName("the 0.1.3 four-argument constructor still builds a request, with no client id")
    void fourArgumentConstructor() {
        ClientCredentialsRequest request =
                new ClientCredentialsRequest("read", null, "eyJ.assertion.sig", TokenTypes.JWT_BEARER_ASSERTION);

        assertThat(request.clientAssertion()).isEqualTo("eyJ.assertion.sig");
        assertThat(request.clientId()).isNull();
    }

    @Test
    @DisplayName("credential operations: a WorkloadIdentity sends its assertion and client_id in the body, no Basic")
    void workloadIdentity() {
        try (StubZone zone = zone()) {
            ClientCredentialsClient.builder(zone.issuer())
                    .credential(WorkloadIdentity.builder(() -> "platform-token")
                            .clientId("app-cred-1")
                            .build())
                    .build()
                    .requestToken();

            StubZone.RecordedRequest request =
                    zone.requests(StubZone.TOKEN_PATH).get(0);
            assertThat(request.formParams())
                    .containsEntry("grant_type", List.of("client_credentials"))
                    .containsEntry("client_assertion", List.of("platform-token"))
                    .containsEntry("client_assertion_type", List.of(TokenTypes.JWT_BEARER_ASSERTION))
                    .containsEntry("client_id", List.of("app-cred-1"));
            assertThat(request.header("Authorization")).isNull();
        }
    }

    @Test
    @DisplayName("row 5: a 2xx response parses into access_token, token_type, expires_in and scope")
    void row5() {
        try (StubZone zone = zone()) {
            TokenResponse token = client(zone).requestToken();

            assertThat(token.accessToken()).isEqualTo("at");
            assertThat(token.tokenType()).isEqualTo("Bearer");
            assertThat(token.expiresIn()).isEqualTo(Duration.ofHours(1));
            assertThat(token.scope()).containsExactly("read", "write");
            assertThat(token.toString()).doesNotContain("\"at\"").doesNotContain("=at,");
        }
    }

    @Test
    @DisplayName("row 6: an OAuth error response is a typed error carrying error and error_description")
    void row6() {
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            zone.respond(
                    "POST",
                    StubZone.TOKEN_PATH,
                    401,
                    "{\"error\":\"invalid_client\",\"error_description\":\"bad secret\",\"error_uri\":\"https://docs\"}");

            assertThatThrownBy(() -> client(zone).requestToken())
                    .isInstanceOfSatisfying(OAuthErrorException.class, e -> {
                        assertThat(e.error()).isEqualTo("invalid_client");
                        assertThat(e.errorDescription()).isEqualTo("bad secret");
                        assertThat(e.errorUri()).isEqualTo("https://docs");
                        assertThat(e.status()).isEqualTo(401);
                        assertThat(e.retryable()).isFalse();
                    });

            zone.respond("POST", StubZone.TOKEN_PATH, 400, "{\"error\":\"invalid_scope\"}");
            assertThatThrownBy(() -> client(zone).requestToken())
                    .isInstanceOfSatisfying(
                            OAuthErrorException.class,
                            e -> assertThat(e.error()).isEqualTo("invalid_scope"));
        }
    }

    @Test
    @DisplayName("row 6a: preserves the denial reason separately from the description")
    void row6a() {
        assertDenialReason(
                "{\"error\":\"access_denied\",\"error_description\":\"Denied\",\"reason\":\"custom_denial\"}",
                "custom_denial");
    }

    @Test
    @DisplayName("row 6b: leaves an omitted reason null without changing retryability")
    void row6b() {
        assertDenialReason("{\"error\":\"access_denied\",\"error_description\":\"Denied\"}", null);
    }

    private void assertDenialReason(String body, String reason) {
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            zone.respond("POST", StubZone.TOKEN_PATH, 400, body);

            assertThatThrownBy(() -> client(zone).requestToken())
                    .isInstanceOfSatisfying(OAuthErrorException.class, e -> {
                        assertThat(e.error()).isEqualTo("access_denied");
                        assertThat(e.reason()).isEqualTo(reason);
                        assertThat(e.errorDescription()).isEqualTo("Denied");
                        assertThat(e.retryable()).isFalse();
                    });
        }
    }

    @Test
    @DisplayName("row 6: a non-OAuth error body is an HTTP error")
    void row6NonOAuthBody() {
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            zone.respond("POST", StubZone.TOKEN_PATH, new StubResponse(502, Map.of(), "<html>bad gateway</html>"));

            assertThatThrownBy(() -> client(zone).requestToken())
                    .isInstanceOfSatisfying(HttpStatusException.class, e -> {
                        assertThat(e).isNotInstanceOf(OAuthErrorException.class);
                        assertThat(e.status()).isEqualTo(502);
                        assertThat(e.retryable()).isTrue();
                    });
        }
    }

    @Test
    @DisplayName("row 6: a 2xx response without an access token is a retryable invalid_response")
    void row6MissingAccessToken() {
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            for (String body : List.of("{\"token_type\":\"Bearer\"}", "not json", "{\"access_token\":\"\"}")) {
                zone.respond("POST", StubZone.TOKEN_PATH, 200, body);

                assertThatThrownBy(() -> client(zone).requestToken())
                        .as(body)
                        .isInstanceOfSatisfying(OAuthProtocolException.class, e -> {
                            assertThat(e.code()).isEqualTo(OAuthProtocolException.INVALID_RESPONSE);
                            assertThat(e.retryable()).isTrue();
                        });
            }
        }
    }

    @Test
    @DisplayName("row 5: token_type defaults to Bearer when the server omits it")
    void tokenTypeDefault() {
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            zone.respond("POST", StubZone.TOKEN_PATH, 200, "{\"access_token\":\"at\"}");

            TokenResponse token = client(zone).requestToken();

            assertThat(token.tokenType()).isEqualTo("Bearer");
            assertThat(token.expiresIn()).isNull();
            assertThat(token.scope()).isEmpty();
        }
    }

    @Test
    @DisplayName("row 7: a discovery network error paces the next discovery request")
    void row7() {
        AtomicInteger discoveries = new AtomicInteger();
        KeycardHttpTransport transport = request -> {
            if (request.uri().getPath().startsWith("/.well-known")) {
                if (discoveries.incrementAndGet() == 1) {
                    throw new NetworkException("refused", new ConnectException("refused"));
                }
                return json(
                        "{\"issuer\":\"https://acme.keycard.cloud\",\"token_endpoint\":\"https://acme.keycard.cloud/token\"}");
            }
            return json(TOKEN_JSON);
        };
        ClientCredentialsClient client = ClientCredentialsClient.builder(URI.create("https://acme.keycard.cloud"))
                .credential(ClientSecret.of("cc-client", "cc-secret"))
                .transport(transport)
                .clock(clock)
                .build();

        assertThatThrownBy(client::requestToken).isInstanceOf(NetworkException.class);
        assertThatThrownBy(client::requestToken).isInstanceOf(NetworkException.class);
        assertThat(discoveries).hasValue(1);
        clock.advance(Duration.ofMillis(1200));
        assertThat(client.requestToken().accessToken()).isEqualTo("at");
        assertThat(discoveries).hasValue(2);
    }

    @Test
    @DisplayName("row 8: discovery 404 is a typed error; a call after negative_ttl discovers again")
    void row8() {
        try (StubZone zone = StubZone.start()) {
            zone.respond("GET", StubZone.DISCOVERY_PATH, 404, "{}");
            ClientCredentialsClient client = client(zone);

            assertThatThrownBy(client::requestToken).isInstanceOfSatisfying(HttpStatusException.class, e -> {
                assertThat(e.status()).isEqualTo(404);
                assertThat(e.retryable()).isFalse();
            });
            assertThatThrownBy(client::requestToken).isInstanceOf(HttpStatusException.class);
            assertThat(zone.requests(StubZone.DISCOVERY_PATH)).hasSize(1);

            clock.advance(Duration.ofMinutes(1));
            zone.serveDiscovery();
            zone.respond("POST", StubZone.TOKEN_PATH, 200, TOKEN_JSON);
            assertThat(client.requestToken().accessToken()).isEqualTo("at");
            assertThat(zone.requests(StubZone.DISCOVERY_PATH)).hasSize(2);
        }
    }

    @Test
    @DisplayName("row 9: a call cancelled during discovery doesn't stop the next call from discovering and succeeding")
    void row9() throws Exception {
        AtomicInteger discoveries = new AtomicInteger();
        CountDownLatch entered = new CountDownLatch(1);
        KeycardHttpTransport transport = request -> {
            if (request.uri().getPath().startsWith("/.well-known")) {
                if (discoveries.incrementAndGet() == 1) {
                    entered.countDown();
                    try {
                        new CountDownLatch(1).await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        throw new NetworkException("interrupted", e);
                    }
                }
                return json(
                        "{\"issuer\":\"https://acme.keycard.cloud\",\"token_endpoint\":\"https://acme.keycard.cloud/token\"}");
            }
            return json(TOKEN_JSON);
        };
        ClientCredentialsClient client = ClientCredentialsClient.builder(URI.create("https://acme.keycard.cloud"))
                .credential(ClientSecret.of("cc-client", "cc-secret"))
                .transport(transport)
                .build();

        AtomicReference<Throwable> cancelled = new AtomicReference<>();
        Thread first = new Thread(() -> {
            try {
                client.requestToken();
            } catch (RuntimeException e) {
                cancelled.set(e);
            }
        });
        first.start();
        assertThat(entered.await(5, TimeUnit.SECONDS)).isTrue();
        first.interrupt();
        first.join(5000);

        assertThat(cancelled.get()).isInstanceOf(NetworkException.class);
        assertThat(client.requestToken().accessToken()).isEqualTo("at");
        assertThat(discoveries).hasValue(2);
    }

    @Test
    @DisplayName("row 10: concurrent cold-cache calls make a single discovery request")
    void row10() throws Exception {
        AtomicInteger discoveries = new AtomicInteger();
        CountDownLatch release = new CountDownLatch(1);
        KeycardHttpTransport transport = request -> {
            if (request.uri().getPath().startsWith("/.well-known")) {
                discoveries.incrementAndGet();
                try {
                    release.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new NetworkException("interrupted", e);
                }
                return json(
                        "{\"issuer\":\"https://acme.keycard.cloud\",\"token_endpoint\":\"https://acme.keycard.cloud/token\"}");
            }
            return json(TOKEN_JSON);
        };
        ClientCredentialsClient client = ClientCredentialsClient.builder(URI.create("https://acme.keycard.cloud"))
                .credential(ClientSecret.of("cc-client", "cc-secret"))
                .transport(transport)
                .build();

        ExecutorService pool = Executors.newFixedThreadPool(6);
        try {
            List<Future<TokenResponse>> calls = new ArrayList<>();
            for (int i = 0; i < 6; i++) {
                calls.add(pool.submit(() -> client.requestToken()));
            }
            Thread.sleep(200);
            release.countDown();
            for (Future<TokenResponse> call : calls) {
                assertThat(call.get(5, TimeUnit.SECONDS).accessToken()).isEqualTo("at");
            }
            assertThat(discoveries).hasValue(1);
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    @DisplayName("row 11: a call after discovery_ttl discovers again")
    void row11() {
        try (StubZone zone = zone()) {
            ClientCredentialsClient client = client(zone);

            client.requestToken();
            clock.advance(Duration.ofMinutes(59));
            client.requestToken();
            assertThat(zone.requests(StubZone.DISCOVERY_PATH)).hasSize(1);

            clock.advance(Duration.ofMinutes(1));
            client.requestToken();
            assertThat(zone.requests(StubZone.DISCOVERY_PATH)).hasSize(2);
            assertThat(zone.requests(StubZone.TOKEN_PATH)).hasSize(3);
        }
    }

    @Test
    @DisplayName("row 12: metadata without token_endpoint is a typed error, remembered for at most negative_ttl")
    void row12() {
        try (StubZone zone = StubZone.start()) {
            zone.respond("GET", StubZone.DISCOVERY_PATH, 200, "{\"issuer\":\"" + zone.issuer() + "\"}");
            ClientCredentialsClient client = client(zone);

            assertThatThrownBy(client::requestToken).isInstanceOfSatisfying(OAuthProtocolException.class, e -> {
                assertThat(e.code()).isEqualTo(OAuthProtocolException.INVALID_METADATA);
                assertThat(e.retryable()).isFalse();
            });
            clock.advance(Duration.ofSeconds(59));
            assertThatThrownBy(client::requestToken).isInstanceOf(OAuthProtocolException.class);
            assertThat(zone.requests(StubZone.DISCOVERY_PATH)).hasSize(1);

            clock.advance(Duration.ofSeconds(1));
            zone.serveDiscovery();
            zone.respond("POST", StubZone.TOKEN_PATH, 200, TOKEN_JSON);
            assertThat(client.requestToken().accessToken()).isEqualTo("at");
            assertThat(zone.requests(StubZone.DISCOVERY_PATH)).hasSize(2);
        }
    }

    @Test
    @DisplayName("credential operations: a credential without client authentication is rejected before any request")
    void credentialWithoutClientAuthentication() {
        Credential exchangeOnly =
                context -> TokenExchangeRequest.builder(context.subjectToken()).build();

        assertThatThrownBy(() -> ClientCredentialsClient.builder(URI.create("https://acme.keycard.cloud"))
                        .credential(exchangeOnly))
                .isInstanceOf(ConfigurationException.class);
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            assertThatThrownBy(() -> ClientCredentialsClient.builder(zone.issuer())
                            .build()
                            .requestToken())
                    .isInstanceOf(ConfigurationException.class);
            assertThat(zone.requests()).isEmpty();
        }
    }

    @Test
    @DisplayName("bounded requests: the token request carries the client's fetch timeout")
    void tokenRequestIsBounded() {
        List<Duration> timeouts = new ArrayList<>();
        KeycardHttpTransport transport = request -> {
            timeouts.add(request.timeout());
            return request.uri().getPath().startsWith("/.well-known")
                    ? json(
                            "{\"issuer\":\"https://acme.keycard.cloud\",\"token_endpoint\":\"https://acme.keycard.cloud/token\"}")
                    : json(TOKEN_JSON);
        };
        ClientCredentialsClient.builder(URI.create("https://acme.keycard.cloud"))
                .credential(ClientSecret.of("cc-client", "cc-secret"))
                .transport(transport)
                .fetchTimeout(Duration.ofSeconds(4))
                .build()
                .requestToken();

        assertThat(timeouts).containsExactly(Duration.ofSeconds(4), Duration.ofSeconds(4));
    }

    @Test
    @DisplayName("row 5a: a Keycard-API-Key response keeps token_type and method as received")
    void row5a() {
        TokenResponse token = requestToken("{\"access_token\":\"k\",\"token_type\":\"Keycard-API-Key\","
                + "\"method\":{\"in\":\"header\",\"name\":\"X-API-Key\"}}");

        assertThat(token.tokenType()).isEqualTo("Keycard-API-Key");
        assertThat(token.method()).isEqualTo(Map.of("in", "header", "name", "X-API-Key"));
    }

    @Test
    @DisplayName("row 5b: a Keycard-Password response keeps token_type, username and method as received")
    void row5b() {
        TokenResponse token = requestToken("{\"access_token\":\"pw\",\"token_type\":\"Keycard-Password\","
                + "\"username\":\"client-id\",\"method\":{\"username\":{\"in\":\"header\",\"name\":\"X-User\"},"
                + "\"password\":{\"in\":\"query\",\"name\":\"secret\"}}}");

        assertThat(token.tokenType()).isEqualTo("Keycard-Password");
        assertThat(token.username()).isEqualTo("client-id");
        assertThat(token.method())
                .isEqualTo(Map.of(
                        "username", Map.of("in", "header", "name", "X-User"),
                        "password", Map.of("in", "query", "name", "secret")));
        assertThat(token.toString()).doesNotContain("client-id");
    }

    @Test
    @DisplayName("row 5c: a Basic response keeps token_type and user_id")
    void row5c() {
        TokenResponse token =
                requestToken("{\"access_token\":\"pw\",\"token_type\":\"Basic\",\"user_id\":\"svc-user\"}");

        assertThat(token.tokenType()).isEqualTo("Basic");
        assertThat(token.userId()).isEqualTo("svc-user");
        assertThat(token.toString()).doesNotContain("svc-user");
    }

    private TokenResponse requestToken(String body) {
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            zone.respond("POST", StubZone.TOKEN_PATH, 200, body);
            return client(zone).requestToken();
        }
    }

    private StubZone zone() {
        StubZone zone = StubZone.start().serveDiscovery();
        zone.respond("POST", StubZone.TOKEN_PATH, 200, TOKEN_JSON);
        return zone;
    }

    private ClientCredentialsClient client(StubZone zone) {
        return ClientCredentialsClient.builder(zone.issuer())
                .credential(ClientSecret.of("cc-client", "cc-secret"))
                .clock(clock)
                .build();
    }

    private static TransportResponse json(String body) {
        return new TransportResponse(200, Map.of("content-type", List.of("application/json")), body);
    }
}
