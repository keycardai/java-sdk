package ai.keycard.oauth.conformance;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import ai.keycard.oauth.AuthorizationServerMetadata;
import ai.keycard.oauth.ClientAuthentication;
import ai.keycard.oauth.ClientAuthenticator;
import ai.keycard.oauth.ClientSecret;
import ai.keycard.oauth.ConfigurationException;
import ai.keycard.oauth.Credential;
import ai.keycard.oauth.HttpStatusException;
import ai.keycard.oauth.IdentityTokenSource;
import ai.keycard.oauth.KeycardException;
import ai.keycard.oauth.KeycardHttpTransport;
import ai.keycard.oauth.NetworkException;
import ai.keycard.oauth.OAuthErrorCodes;
import ai.keycard.oauth.OAuthErrorException;
import ai.keycard.oauth.OAuthProtocolException;
import ai.keycard.oauth.TokenExchangeClient;
import ai.keycard.oauth.TokenExchangeContext;
import ai.keycard.oauth.TokenExchangeRequest;
import ai.keycard.oauth.TokenPresentation;
import ai.keycard.oauth.TokenResponse;
import ai.keycard.oauth.TokenTypes;
import ai.keycard.oauth.TransportResponse;
import ai.keycard.oauth.WorkloadIdentity;
import ai.keycard.oauth.WorkloadIdentityRuntimeException;
import ai.keycard.oauth.testing.StubZone;
import ai.keycard.oauth.testing.TestClock;
import com.nimbusds.jose.util.JSONObjectUtils;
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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

class TokenExchangeConformanceTest {

    private static final URI RESOURCE = URI.create("https://api.example.com");
    private static final String TOKEN_JSON = "{\"access_token\":\"xt\",\"token_type\":\"Bearer\",\"expires_in\":300,"
            + "\"scope\":\"read\",\"issued_token_type\":\"urn:ietf:params:oauth:token-type:access_token\"}";
    private static final String METADATA =
            "{\"issuer\":\"https://acme.keycard.cloud\",\"token_endpoint\":\"https://acme.keycard.cloud/token\"}";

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
    @DisplayName("supplied metadata bypasses discovery and selects the credential issuer")
    void suppliedMetadataAuthenticates() {
        URI withSlash = URI.create(SUPPLIED_ISSUER + "/");
        for (boolean explicitIssuer : List.of(false, true)) {
            URI expectedIssuer = explicitIssuer ? withSlash : SUPPLIED_ISSUER;
            AtomicInteger postCount = new AtomicInteger();
            var builder = explicitIssuer ? TokenExchangeClient.builder(withSlash) : TokenExchangeClient.builder();
            builder.metadata(suppliedMetadata(SUPPLIED_ENDPOINT))
                    .transport(request -> {
                        postCount.incrementAndGet();
                        assertThat(request.method()).isEqualTo("POST");
                        assertThat(request.uri()).isEqualTo(SUPPLIED_ENDPOINT);
                        return new TransportResponse(200, Map.of(), TOKEN_JSON);
                    })
                    .credential(context -> {
                        assertThat(context.issuer()).isEqualTo(expectedIssuer);
                        assertThat(context.tokenEndpoint()).isEqualTo(SUPPLIED_ENDPOINT);
                        return TokenExchangeRequest.builder("subject")
                                .clientAssertion("assertion", "jwt")
                                .build();
                    })
                    .build()
                    .exchangeToken(TokenExchangeRequest.builder("subject").build());
            assertThat(postCount).hasValue(1);
        }
    }

    @Test
    @DisplayName("mismatched issuers are configuration errors")
    void suppliedIssuerMismatch() {
        assertThatThrownBy(() -> TokenExchangeClient.builder(URI.create("https://other.example"))
                        .metadata(suppliedMetadata(SUPPLIED_ENDPOINT))
                        .build())
                .isInstanceOf(ConfigurationException.class);
    }

    @Test
    @DisplayName("supplied metadata must have a token endpoint")
    void suppliedEndpointMissing() {
        assertThatThrownBy(() -> TokenExchangeClient.builder()
                        .metadata(suppliedMetadata(null))
                        .build())
                .isInstanceOf(ConfigurationException.class);
    }

    @Test
    @DisplayName("issuer-only clients discover once within the TTL")
    void issuerOnlyCachesDiscovery() {
        List<String> calls = new ArrayList<>();
        var client = TokenExchangeClient.builder(SUPPLIED_ISSUER)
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
        client.exchangeToken(TokenExchangeRequest.builder("subject").build());
        client.exchangeToken(TokenExchangeRequest.builder("subject").build());
        assertThat(calls).containsExactly("GET", "POST", "POST");
    }

    @Test
    @DisplayName("rejects an insecure supplied token endpoint")
    void suppliedEndpointInsecure() {
        assertThatThrownBy(() -> TokenExchangeClient.builder()
                        .metadata(suppliedMetadata(URI.create("http://endpoint.example/custom")))
                        .build())
                .isInstanceOf(ConfigurationException.class);
    }

    @Test
    @DisplayName("posts to a supplied loopback HTTP endpoint")
    void suppliedLoopbackEndpoint() {
        URI endpoint = URI.create("http://127.0.0.1/custom");
        List<URI> calls = new ArrayList<>();
        TokenExchangeClient.builder()
                .metadata(suppliedMetadata(endpoint))
                .credential(ClientSecret.of("client", "secret"))
                .transport(request -> {
                    calls.add(request.uri());
                    assertThat(request.method()).isEqualTo("POST");
                    return new TransportResponse(200, Map.of(), TOKEN_JSON);
                })
                .build()
                .exchangeToken(TokenExchangeRequest.builder("subject").build());
        assertThat(calls).containsExactly(endpoint);
    }

    @Test
    @DisplayName("surfaces a token redirect as a typed HTTP error")
    void suppliedRedirectIsHttpError() {
        List<URI> calls = new ArrayList<>();
        var client = TokenExchangeClient.builder()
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
        assertThatThrownBy(() -> client.exchangeToken(
                        TokenExchangeRequest.builder("subject").build()))
                .isExactlyInstanceOf(HttpStatusException.class)
                .satisfies(error ->
                        assertThat(((HttpStatusException) error).status()).isEqualTo(302));
        assertThat(calls).containsExactly(SUPPLIED_ENDPOINT);
    }

    @Test
    @DisplayName("a credential and client print an identity source's type without calling its toString")
    void identitySourcesPrintTheirTypeWithoutInvokingToString() {
        var source = new IdentityTokenSource() {
            @Override
            public String identityToken() {
                return "secret-source-token";
            }

            @Override
            public String toString() {
                return identityToken();
            }
        };
        WorkloadIdentity credential =
                WorkloadIdentity.builder(source).clientId("public-client").build();
        TokenExchangeClient client = TokenExchangeClient.builder(URI.create("https://acme.keycard.cloud"))
                .credential(credential)
                .actor(source)
                .build();

        assertThat(credential.toString())
                .contains(source.getClass().getName(), "public-client")
                .doesNotContain("secret-source-token");
        assertThat(client.toString())
                .contains(
                        "https://acme.keycard.cloud",
                        WorkloadIdentity.class.getName(),
                        source.getClass().getName())
                .doesNotContain("secret-source-token", "public-client");
    }

    @Test
    @DisplayName("requests and responses omit tokens from display and response JSON retains them")
    void requestsAndResponsesOmitTokensFromDisplayAndResponseJSONRetainsThem() throws Exception {
        TokenExchangeRequest request = TokenExchangeRequest.builder("secret-subject")
                .actorToken("secret-actor", TokenTypes.JWT)
                .clientAssertion("secret-assertion", TokenTypes.JWT_BEARER_ASSERTION)
                .scope("read")
                .build();
        assertThat(request.toString())
                .contains(
                        "grantType=" + TokenTypes.TOKEN_EXCHANGE_GRANT,
                        "scope=read",
                        "actorTokenType=" + TokenTypes.JWT)
                .doesNotContain("secret-subject", "secret-actor", "secret-assertion");

        Map<String, Object> tokens =
                Map.of("access_token", "secret-access", "refresh_token", "secret-refresh", "id_token", "secret-id");
        TokenResponse response = new TokenResponse(
                "secret-access",
                "Bearer",
                Duration.ofSeconds(300),
                List.of("read"),
                TokenTypes.ACCESS_TOKEN,
                "secret-refresh",
                "secret-id",
                tokens);
        assertThat(response.toString())
                .contains(
                        "tokenType=Bearer",
                        "expiresIn=PT5M",
                        "scope=[read]",
                        "issuedTokenType=" + TokenTypes.ACCESS_TOKEN)
                .doesNotContain("secret-access", "secret-refresh", "secret-id");
        assertThat(JSONObjectUtils.parse(JSONObjectUtils.toJSONString(response.raw())))
                .containsAllEntriesOf(tokens);
    }

    @Test
    @DisplayName("a request with only subject_token defaults grant_type and subject_token_type")
    void aRequestWithOnlySubjectTokenDefaultsGrantTypeAndSubjectTokenType() {
        try (StubZone zone = zone()) {
            client(zone).exchangeToken(TokenExchangeRequest.builder("subject").build());

            assertThat(form(zone))
                    .containsEntry("grant_type", List.of(TokenTypes.TOKEN_EXCHANGE_GRANT))
                    .containsEntry("subject_token", List.of("subject"))
                    .containsEntry("subject_token_type", List.of(TokenTypes.ACCESS_TOKEN))
                    .doesNotContainKeys("resource", "scope", "actor_token", "actor_token_type", "audience");
        }
    }

    @Test
    @DisplayName("resource, scope and actor_token with actor_token_type are form-encoded")
    void resourceScopeAndActorTokenWithActorTokenTypeAreFormEncoded() {
        try (StubZone zone = zone()) {
            client(zone)
                    .exchangeToken(TokenExchangeRequest.builder("subject")
                            .resource(RESOURCE)
                            .scope("read write")
                            .audience("aud-1")
                            .requestedTokenType(TokenTypes.ACCESS_TOKEN)
                            .actorToken("actor.jwt", TokenTypes.JWT)
                            .build());

            assertThat(form(zone))
                    .containsEntry("resource", List.of(RESOURCE.toString()))
                    .containsEntry("scope", List.of("read write"))
                    .containsEntry("audience", List.of("aud-1"))
                    .containsEntry("requested_token_type", List.of(TokenTypes.ACCESS_TOKEN))
                    .containsEntry("actor_token", List.of("actor.jwt"))
                    .containsEntry("actor_token_type", List.of(TokenTypes.JWT));
        }
    }

    @Test
    @DisplayName("actor_token without actor_token_type is rejected before any request")
    void actorTokenWithoutActorTokenTypeIsRejectedBeforeAnyRequest() {
        assertThatThrownBy(() -> new TokenExchangeRequest(
                        TokenTypes.TOKEN_EXCHANGE_GRANT,
                        "s",
                        TokenTypes.ACCESS_TOKEN,
                        null,
                        null,
                        null,
                        null,
                        "actor",
                        null,
                        null,
                        null,
                        null))
                .isInstanceOf(ConfigurationException.class);
    }

    @Test
    @DisplayName("a shared-secret credential sends an HTTP Basic Authorization header")
    void aSharedSecretCredentialSendsAnHTTPBasicAuthorizationHeader() {
        try (StubZone zone = zone()) {
            client(zone).exchangeToken("subject", RESOURCE);

            StubZone.RecordedRequest request =
                    zone.requests(StubZone.TOKEN_PATH).get(0);
            assertThat(request.header("Authorization"))
                    .isEqualTo("Basic " + ClientSecretConformanceTest.basic("gw", "gw-secret"));
            assertThat(request.formParams()).doesNotContainKeys("client_id", "client_secret", "client_assertion");
        }
    }

    @Test
    @DisplayName("a request carrying client_assertion, with no secret configured, has no Basic header")
    void aRequestCarryingClientAssertionWithNoSecretConfiguredHasNoBasicHeader() {
        try (StubZone zone = zone()) {
            TokenExchangeClient.builder(zone.issuer())
                    .build()
                    .exchangeToken(TokenExchangeRequest.builder("subject")
                            .clientAssertion("assertion.jwt", TokenTypes.JWT_BEARER_ASSERTION)
                            .build());

            StubZone.RecordedRequest request =
                    zone.requests(StubZone.TOKEN_PATH).get(0);
            assertThat(request.formParams())
                    .containsEntry("client_assertion", List.of("assertion.jwt"))
                    .containsEntry("client_assertion_type", List.of(TokenTypes.JWT_BEARER_ASSERTION));
            assertThat(request.header("Authorization")).isNull();
        }
    }

    @Test
    @DisplayName("a prepared client_assertion, its type and client_id go in the body, no Basic")
    void aPreparedClientAssertionItsTypeAndClientIdGoInTheBodyNoBasic() {
        try (StubZone zone = zone()) {
            TokenExchangeClient.builder(zone.issuer())
                    .credential(WorkloadIdentity.builder(() -> "svid.jwt")
                            .clientId("engine")
                            .build())
                    .build()
                    .exchangeToken("subject", RESOURCE);

            StubZone.RecordedRequest request =
                    zone.requests(StubZone.TOKEN_PATH).get(0);
            assertThat(request.formParams())
                    .containsEntry("client_assertion", List.of("svid.jwt"))
                    .containsEntry("client_assertion_type", List.of(TokenTypes.JWT_BEARER_ASSERTION))
                    .containsEntry("client_id", List.of("engine"))
                    .containsEntry("resource", List.of(RESOURCE.toString()));
            assertThat(request.header("Authorization")).isNull();
        }
    }

    @Test
    @DisplayName("direct exchange prepares only authentication and preserves caller fields")
    void directExchangePreparesOnlyAuthenticationAndPreservesCallerFields() {
        try (StubZone zone = zone()) {
            TokenExchangeClient.builder(zone.issuer())
                    .credential(context -> {
                        assertThat(context.subjectToken()).isEqualTo("subject");
                        assertThat(context.resource()).isEqualTo(RESOURCE);
                        assertThat(context.issuer()).isEqualTo(zone.issuer());
                        assertThat(context.tokenEndpoint())
                                .isEqualTo(zone.issuer().resolve(StubZone.TOKEN_PATH));
                        return TokenExchangeRequest.builder("ignored")
                                .resource(URI.create("https://ignored.example.com"))
                                .scope("ignored")
                                .clientAssertion("prepared.jwt", TokenTypes.JWT_BEARER_ASSERTION)
                                .clientId("prepared-client")
                                .build();
                    })
                    .build()
                    .exchangeToken(TokenExchangeRequest.builder("subject")
                            .resource(RESOURCE)
                            .scope("read")
                            .build());

            StubZone.RecordedRequest request =
                    zone.requests(StubZone.TOKEN_PATH).get(0);
            assertThat(request.formParams())
                    .containsEntry("subject_token", List.of("subject"))
                    .containsEntry("resource", List.of(RESOURCE.toString()))
                    .containsEntry("scope", List.of("read"))
                    .containsEntry("client_assertion", List.of("prepared.jwt"))
                    .containsEntry("client_assertion_type", List.of(TokenTypes.JWT_BEARER_ASSERTION))
                    .containsEntry("client_id", List.of("prepared-client"));
            assertThat(request.header("Authorization")).isNull();
        }
    }

    @Test
    @DisplayName("a caller assertion bypasses credential preparation")
    void aCallerAssertionBypassesCredentialPreparation() {
        try (StubZone zone = zone()) {
            TokenExchangeClient.builder(zone.issuer())
                    .credential(context -> {
                        throw new AssertionError("should not prepare");
                    })
                    .build()
                    .exchangeToken(TokenExchangeRequest.builder("subject")
                            .clientAssertion("caller.jwt", TokenTypes.JWT_BEARER_ASSERTION)
                            .clientId("caller-client")
                            .build());

            StubZone.RecordedRequest request =
                    zone.requests(StubZone.TOKEN_PATH).get(0);
            assertThat(request.formParams())
                    .containsEntry("client_assertion", List.of("caller.jwt"))
                    .containsEntry("client_assertion_type", List.of(TokenTypes.JWT_BEARER_ASSERTION))
                    .containsEntry("client_id", List.of("caller-client"));
            assertThat(request.header("Authorization")).isNull();
        }
    }

    @Test
    @DisplayName("a failed identity source aborts before the token POST")
    void aFailedIdentitySourceAbortsBeforeTheTokenPOST() {
        try (StubZone zone = zone()) {
            IllegalStateException failure = new IllegalStateException("source unavailable");
            TokenExchangeClient client = TokenExchangeClient.builder(zone.issuer())
                    .credential(WorkloadIdentity.of(() -> {
                        throw failure;
                    }))
                    .build();

            assertThatThrownBy(() -> client.exchangeToken(
                            TokenExchangeRequest.builder("subject").build()))
                    .isInstanceOf(WorkloadIdentityRuntimeException.class)
                    .hasCause(failure);
            assertThat(zone.requests(StubZone.TOKEN_PATH)).isEmpty();
        }
    }

    @Test
    @DisplayName("the prepared client ID replaces the caller's, or is omitted for v1")
    void thePreparedClientIDReplacesTheCallerSOrIsOmittedForV1() {
        try (StubZone zone = zone()) {
            TokenExchangeRequest request = TokenExchangeRequest.builder("subject")
                    .clientId("caller-client")
                    .build();
            TokenExchangeClient.builder(zone.issuer())
                    .credential(WorkloadIdentity.builder(() -> "prepared.jwt")
                            .clientId("engine")
                            .build())
                    .build()
                    .exchangeToken(request);
            TokenExchangeClient.builder(zone.issuer())
                    .credential(WorkloadIdentity.of(() -> "prepared.jwt"))
                    .build()
                    .exchangeToken(request);

            List<StubZone.RecordedRequest> posts = zone.requests(StubZone.TOKEN_PATH);
            assertThat(posts.get(0).formParams()).containsEntry("client_id", List.of("engine"));
            assertThat(posts.get(1).formParams()).doesNotContainKey("client_id");
        }
    }

    @Test
    @DisplayName("a request client_id with Basic is rejected before discovery or actor lookup")
    void aRequestClientIdWithBasicIsRejectedBeforeDiscoveryOrActorLookup() {
        try (StubZone zone = zone()) {
            AtomicInteger actorCalls = new AtomicInteger();
            TokenExchangeClient client = TokenExchangeClient.builder(zone.issuer())
                    .credential(ClientSecret.of("gw", "gw-secret"))
                    .actor(() -> {
                        actorCalls.incrementAndGet();
                        return "actor.jwt";
                    })
                    .build();
            TokenExchangeRequest request = TokenExchangeRequest.builder("subject")
                    .clientId("request-id")
                    .build();

            assertThatThrownBy(() -> client.exchangeToken(request))
                    .isInstanceOfSatisfying(
                            ConfigurationException.class,
                            e -> assertThat(e.retryable()).isFalse())
                    .hasMessageContaining("HTTP Basic");
            assertThat(actorCalls).hasValue(0);
            assertThat(zone.requests()).isEmpty();
        }
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = "request-id")
    @DisplayName("an explicit assertion suppresses Basic with or without a request client_id")
    void anExplicitAssertionSuppressesBasicWithOrWithoutARequestClientId(String clientId) {
        try (StubZone zone = zone()) {
            client(zone)
                    .exchangeToken(TokenExchangeRequest.builder("subject")
                            .clientAssertion("assertion.jwt", TokenTypes.JWT_BEARER_ASSERTION)
                            .clientId(clientId)
                            .build());

            StubZone.RecordedRequest request =
                    zone.requests(StubZone.TOKEN_PATH).get(0);
            var form = assertThat(request.formParams())
                    .containsEntry("client_assertion", List.of("assertion.jwt"))
                    .containsEntry("client_assertion_type", List.of(TokenTypes.JWT_BEARER_ASSERTION));
            if (clientId == null) {
                form.doesNotContainKey("client_id");
            } else {
                form.containsEntry("client_id", List.of(clientId));
            }
            assertThat(request.header("Authorization")).isNull();
        }
    }

    @Test
    void customBasicAuthenticatorRejectsRequestClientIdBeforePosting() {
        class CustomCredential implements Credential, ClientAuthenticator {
            @Override
            public TokenExchangeRequest prepareTokenExchangeRequest(TokenExchangeContext context) {
                return TokenExchangeRequest.builder(context.subjectToken()).build();
            }

            @Override
            public ClientAuthentication authenticate(URI issuer, URI endpoint) {
                return ClientAuthentication.header("authorization", "basic Z3c6Z3ctc2VjcmV0");
            }
        }

        try (StubZone zone = zone()) {
            TokenExchangeClient client = TokenExchangeClient.builder(zone.issuer())
                    .credential(new CustomCredential())
                    .build();
            TokenExchangeRequest request = TokenExchangeRequest.builder("subject")
                    .clientId("request-id")
                    .build();

            assertThatThrownBy(() -> client.exchangeToken(request))
                    .isInstanceOf(ConfigurationException.class)
                    .hasMessageContaining("HTTP Basic");
            assertThat(zone.requests(StubZone.TOKEN_PATH)).isEmpty();
        }
    }

    @Test
    @DisplayName("a 2xx response parses access_token, token_type, expires_in, scope, issued_token_type")
    void aXxResponseParsesAccessTokenTokenTypeExpiresInScopeIssuedTokenType() {
        try (StubZone zone = zone()) {
            TokenResponse token = client(zone).exchangeToken("subject", RESOURCE);

            assertThat(token.accessToken()).isEqualTo("xt");
            assertThat(token.tokenType()).isEqualTo("Bearer");
            assertThat(token.expiresIn()).isEqualTo(Duration.ofMinutes(5));
            assertThat(token.scope()).containsExactly("read");
            assertThat(token.issuedTokenType()).isEqualTo(TokenTypes.ACCESS_TOKEN);
        }
    }

    @Test
    @DisplayName("an OAuth error response is a typed error carrying error and error_description")
    void anOAuthErrorResponseIsATypedErrorCarryingErrorAndErrorDescription() {
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            for (String code : List.of("invalid_grant", "invalid_target", "invalid_scope", "unauthorized_client")) {
                zone.respond(
                        "POST",
                        StubZone.TOKEN_PATH,
                        400,
                        "{\"error\":\"" + code + "\",\"error_description\":\"nope\"}");

                assertThatThrownBy(() -> client(zone).exchangeToken("subject", RESOURCE))
                        .as(code)
                        .isInstanceOfSatisfying(OAuthErrorException.class, e -> {
                            assertThat(e.error()).isEqualTo(code);
                            assertThat(e.errorDescription()).isEqualTo("nope");
                        });
            }
        }
    }

    @Test
    @DisplayName("preserves the denial reason separately from the description")
    void preservesTheDenialReasonSeparatelyFromTheDescription() {
        assertDenialReason(
                "{\"error\":\"access_denied\",\"error_description\":\"Denied\",\"reason\":\"custom_denial\"}",
                "custom_denial");
    }

    @Test
    @DisplayName("leaves an omitted reason null without changing retryability")
    void leavesAnOmittedReasonNullWithoutChangingRetryability() {
        assertDenialReason("{\"error\":\"access_denied\",\"error_description\":\"Denied\"}", null);
    }

    private void assertDenialReason(String body, String reason) {
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            zone.respond("POST", StubZone.TOKEN_PATH, 400, body);

            assertThatThrownBy(() -> client(zone).exchangeToken("subject", RESOURCE))
                    .isInstanceOfSatisfying(OAuthErrorException.class, e -> {
                        assertThat(e.error()).isEqualTo("access_denied");
                        assertThat(e.reason()).isEqualTo(reason);
                        assertThat(e.errorDescription()).isEqualTo("Denied");
                        assertThat(e.retryable()).isFalse();
                    });
        }
    }

    @Test
    @DisplayName("a response missing access_token is an error")
    void aResponseMissingAccessTokenIsAnError() {
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            zone.respond("POST", StubZone.TOKEN_PATH, 200, "{\"token_type\":\"Bearer\"}");

            assertThatThrownBy(() -> client(zone).exchangeToken("subject", RESOURCE))
                    .isInstanceOfSatisfying(
                            OAuthProtocolException.class,
                            e -> assertThat(e.code()).isEqualTo(OAuthProtocolException.INVALID_RESPONSE));
        }
    }

    @Test
    @DisplayName("a discovery network error paces the next discovery request")
    void aDiscoveryNetworkErrorPacesTheNextDiscoveryRequest() {
        AtomicInteger discoveries = new AtomicInteger();
        KeycardHttpTransport transport = request -> {
            if (request.uri().getPath().startsWith("/.well-known")) {
                if (discoveries.incrementAndGet() == 1) {
                    throw new NetworkException("refused", new ConnectException("refused"));
                }
                return json(METADATA);
            }
            return json(TOKEN_JSON);
        };
        TokenExchangeClient client = transportClient(transport);

        assertThatThrownBy(() -> client.exchangeToken("subject", RESOURCE)).isInstanceOf(NetworkException.class);
        assertThatThrownBy(() -> client.exchangeToken("subject", RESOURCE)).isInstanceOf(NetworkException.class);
        assertThat(discoveries).hasValue(1);
        clock.advance(Duration.ofMillis(1200));
        assertThat(client.exchangeToken("subject", RESOURCE).accessToken()).isEqualTo("xt");
        assertThat(discoveries).hasValue(2);
    }

    @Test
    @DisplayName("discovery 404 is a typed error; a call after negative_ttl discovers again")
    void discoveryIsATypedErrorACallAfterNegativeTtlDiscoversAgain() {
        try (StubZone zone = StubZone.start()) {
            zone.respond("GET", StubZone.DISCOVERY_PATH, 404, "{}");
            TokenExchangeClient client = client(zone);

            assertThatThrownBy(() -> client.exchangeToken("subject", RESOURCE)).isInstanceOf(HttpStatusException.class);
            assertThatThrownBy(() -> client.exchangeToken("subject", RESOURCE)).isInstanceOf(HttpStatusException.class);
            assertThat(zone.requests(StubZone.DISCOVERY_PATH)).hasSize(1);

            clock.advance(Duration.ofMinutes(1));
            zone.serveDiscovery();
            zone.respond("POST", StubZone.TOKEN_PATH, 200, TOKEN_JSON);
            assertThat(client.exchangeToken("subject", RESOURCE).accessToken()).isEqualTo("xt");
        }
    }

    @Test
    @DisplayName("a call cancelled during discovery doesn't stop the next one")
    void aCallCancelledDuringDiscoveryDoesnTStopTheNextOne() throws Exception {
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
                return json(METADATA);
            }
            return json(TOKEN_JSON);
        };
        TokenExchangeClient client = transportClient(transport);

        AtomicReference<Throwable> cancelled = new AtomicReference<>();
        Thread first = new Thread(() -> {
            try {
                client.exchangeToken("subject", RESOURCE);
            } catch (RuntimeException e) {
                cancelled.set(e);
            }
        });
        first.start();
        assertThat(entered.await(5, TimeUnit.SECONDS)).isTrue();
        first.interrupt();
        first.join(5000);

        assertThat(cancelled.get()).isInstanceOf(NetworkException.class);
        assertThat(client.exchangeToken("subject", RESOURCE).accessToken()).isEqualTo("xt");
    }

    @Test
    @DisplayName("concurrent cold-cache calls make a single discovery request")
    void concurrentColdCacheCallsMakeASingleDiscoveryRequest() throws Exception {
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
                return json(METADATA);
            }
            return json(TOKEN_JSON);
        };
        TokenExchangeClient client = transportClient(transport);

        ExecutorService pool = Executors.newFixedThreadPool(6);
        try {
            List<Future<TokenResponse>> calls = new ArrayList<>();
            for (int i = 0; i < 6; i++) {
                calls.add(pool.submit(() -> client.exchangeToken("subject", RESOURCE)));
            }
            Thread.sleep(200);
            release.countDown();
            for (Future<TokenResponse> call : calls) {
                assertThat(call.get(5, TimeUnit.SECONDS).accessToken()).isEqualTo("xt");
            }
            assertThat(discoveries).hasValue(1);
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    @DisplayName("a call after discovery_ttl discovers again")
    void aCallAfterDiscoveryTtlDiscoversAgain() {
        try (StubZone zone = zone()) {
            TokenExchangeClient client = client(zone);

            client.exchangeToken("subject", RESOURCE);
            clock.advance(Duration.ofMinutes(59));
            client.exchangeToken("subject", RESOURCE);
            assertThat(zone.requests(StubZone.DISCOVERY_PATH)).hasSize(1);
            clock.advance(Duration.ofMinutes(1));
            client.exchangeToken("subject", RESOURCE);
            assertThat(zone.requests(StubZone.DISCOVERY_PATH)).hasSize(2);
        }
    }

    @Test
    @DisplayName("metadata without token_endpoint is a typed error, remembered for at most negative_ttl")
    void metadataWithoutTokenEndpointIsATypedErrorRememberedForAtMostNegativeTtl() {
        try (StubZone zone = StubZone.start()) {
            zone.respond("GET", StubZone.DISCOVERY_PATH, 200, "{\"issuer\":\"" + zone.issuer() + "\"}");
            TokenExchangeClient client = client(zone);

            assertThatThrownBy(() -> client.exchangeToken("subject", RESOURCE))
                    .isInstanceOfSatisfying(OAuthProtocolException.class, e -> {
                        assertThat(e.code()).isEqualTo(OAuthProtocolException.INVALID_METADATA);
                        assertThat(e.retryable()).isFalse();
                    });
            clock.advance(Duration.ofMinutes(1));
            zone.serveDiscovery();
            zone.respond("POST", StubZone.TOKEN_PATH, 200, TOKEN_JSON);
            assertThat(client.exchangeToken("subject", RESOURCE).accessToken()).isEqualTo("xt");
            assertThat(zone.requests(StubZone.DISCOVERY_PATH)).hasSize(2);
        }
    }

    @Test
    @DisplayName("exchange-path errors carry retryable from their code or status")
    void exchangePathErrorsCarryRetryableFromTheirCodeOrStatus() {
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            for (String code : OAuthErrorCodes.PERMANENT) {
                zone.respond("POST", StubZone.TOKEN_PATH, 400, "{\"error\":\"" + code + "\"}");
                assertThat(caught(zone).retryable()).as(code).isFalse();
            }
            for (String code :
                    List.of("invalid_response", "server_error", "temporarily_unavailable", "invalid_grant")) {
                zone.respond("POST", StubZone.TOKEN_PATH, 400, "{\"error\":\"" + code + "\"}");
                assertThat(caught(zone).retryable()).as(code).isTrue();
            }
            for (int status : List.of(429, 500, 502, 503)) {
                zone.respond("POST", StubZone.TOKEN_PATH, status, "");
                assertThat(caught(zone).retryable()).as("%d", status).isTrue();
            }
            zone.respond("POST", StubZone.TOKEN_PATH, 400, "");
            assertThat(caught(zone).retryable()).isFalse();
        }
    }

    @Test
    @DisplayName("a connection failure through the real transport is a retryable network error")
    void aConnectionFailureThroughTheRealTransportIsARetryableNetworkError() throws Exception {
        URI closed = AuthorizationServerDiscoveryConformanceTest.closedPort();
        TokenExchangeClient client = TokenExchangeClient.builder(closed)
                .credential(ClientSecret.of("gw", "gw-secret"))
                .build();

        assertThatThrownBy(() -> client.exchangeToken("subject", RESOURCE))
                .isInstanceOfSatisfying(
                        NetworkException.class, e -> assertThat(e.retryable()).isTrue());
    }

    @Test
    @DisplayName("configuration errors are not retryable, and nothing is sent")
    void configurationErrorsAreNotRetryableAndNothingIsSent() {
        try (StubZone zone = zone()) {
            TokenExchangeClient noCredential =
                    TokenExchangeClient.builder(zone.issuer()).build();

            assertThatThrownBy(() -> noCredential.exchangeToken(
                            TokenExchangeRequest.builder("subject").build()))
                    .isInstanceOfSatisfying(
                            ConfigurationException.class,
                            e -> assertThat(e.retryable()).isFalse());
            assertThatThrownBy(() -> noCredential.exchangeToken("subject", RESOURCE))
                    .isInstanceOf(ConfigurationException.class);
            assertThat(zone.requests()).isEmpty();
        }
    }

    @Test
    @DisplayName("a Keycard-API-Key response keeps token_type and method as received")
    void aKeycardAPIKeyResponseKeepsTokenTypeAndMethodAsReceived() {
        TokenResponse token = exchange("{\"access_token\":\"k\",\"token_type\":\"Keycard-API-Key\","
                + "\"method\":{\"in\":\"header\",\"name\":\"X-API-Key\"}}");

        assertThat(token.tokenType()).isEqualTo("Keycard-API-Key");
        assertThat(token.method()).isEqualTo(Map.of("in", "header", "name", "X-API-Key"));
    }

    @Test
    @DisplayName("a Keycard-Password response keeps token_type, username and method as received")
    void aKeycardPasswordResponseKeepsTokenTypeUsernameAndMethodAsReceived() {
        TokenResponse token = exchange("{\"access_token\":\"pw\",\"token_type\":\"Keycard-Password\","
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
    @DisplayName("a Basic response keeps token_type and user_id")
    void aBasicResponseKeepsTokenTypeAndUserId() {
        TokenResponse token = exchange("{\"access_token\":\"pw\",\"token_type\":\"Basic\",\"user_id\":\"svc-user\"}");

        assertThat(token.tokenType()).isEqualTo("Basic");
        assertThat(token.userId()).isEqualTo("svc-user");
        assertThat(token.toString()).doesNotContain("svc-user");
    }

    @Test
    @DisplayName("an unknown token_type is kept and does not fail the exchange")
    void anUnknownTokenTypeIsKeptAndDoesNotFailTheExchange() {
        TokenResponse token = exchange("{\"access_token\":\"t\",\"token_type\":\"MAC\"}");

        assertThat(token.tokenType()).isEqualTo("MAC");
    }

    @Test
    @DisplayName("a token_type that is not a string fails the exchange")
    void aTokenTypeThatIsNotAStringFailsTheExchange() {
        assertThatThrownBy(() -> exchange("{\"access_token\":\"t\",\"token_type\":7}"))
                .isInstanceOfSatisfying(
                        OAuthProtocolException.class,
                        e -> assertThat(e.code()).isEqualTo(OAuthProtocolException.INVALID_RESPONSE));
    }

    @Test
    @DisplayName("a null token_type means absent, so the token type is Bearer")
    void nullTokenTypeIsAbsent() {
        TokenResponse token = exchange("{\"access_token\":\"t\",\"token_type\":null}");

        assertThat(token.tokenType()).isEqualTo("Bearer");
    }

    @Test
    @DisplayName("an empty token_type is kept and placement sends it as Bearer")
    void anEmptyTokenTypeIsKeptAndPlacementSendsItAsBearer() {
        TokenResponse token = exchange("{\"access_token\":\"t\",\"token_type\":\"\"}");

        assertThat(token.tokenType()).isEmpty();
        assertThat(TokenPresentation.of(token).headers()).containsEntry("Authorization", "Bearer t");
    }

    private TokenResponse exchange(String body) {
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            zone.respond("POST", StubZone.TOKEN_PATH, 200, body);
            return client(zone).exchangeToken("subject", RESOURCE);
        }
    }

    private KeycardException caught(StubZone zone) {
        try {
            client(zone).exchangeToken("subject", RESOURCE);
        } catch (KeycardException e) {
            return e;
        }
        throw new AssertionError("expected an exception");
    }

    private StubZone zone() {
        StubZone zone = StubZone.start().serveDiscovery();
        zone.respond("POST", StubZone.TOKEN_PATH, 200, TOKEN_JSON);
        return zone;
    }

    private TokenExchangeClient client(StubZone zone) {
        return TokenExchangeClient.builder(zone.issuer())
                .credential(ClientSecret.of("gw", "gw-secret"))
                .clock(clock)
                .build();
    }

    private TokenExchangeClient transportClient(KeycardHttpTransport transport) {
        return TokenExchangeClient.builder(URI.create("https://acme.keycard.cloud"))
                .credential(ClientSecret.of("gw", "gw-secret"))
                .transport(transport)
                .clock(clock)
                .build();
    }

    private static Map<String, List<String>> form(StubZone zone) {
        return zone.requests(StubZone.TOKEN_PATH).get(0).formParams();
    }

    private static TransportResponse json(String body) {
        return new TransportResponse(200, Map.of("content-type", List.of("application/json")), body);
    }
}
