package ai.keycard.oauth.conformance;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import ai.keycard.oauth.AuthorizationServerDiscovery;
import ai.keycard.oauth.AuthorizationServerMetadata;
import ai.keycard.oauth.ClientAuthentication;
import ai.keycard.oauth.ClientAuthenticator;
import ai.keycard.oauth.ClientSecret;
import ai.keycard.oauth.ConfigurationException;
import ai.keycard.oauth.Credential;
import ai.keycard.oauth.HttpStatusException;
import ai.keycard.oauth.KeycardHttpTransport;
import ai.keycard.oauth.NetworkException;
import ai.keycard.oauth.OAuthErrorException;
import ai.keycard.oauth.TokenExchangeContext;
import ai.keycard.oauth.TokenExchangeRequest;
import ai.keycard.oauth.TokenRevocationClient;
import ai.keycard.oauth.TokenTypes;
import ai.keycard.oauth.TransportRequest;
import ai.keycard.oauth.WebIdentity;
import ai.keycard.oauth.WorkloadIdentity;
import ai.keycard.oauth.testing.BasicAuth;
import ai.keycard.oauth.testing.StubZone;
import ai.keycard.oauth.testing.StubZone.RecordedRequest;
import ai.keycard.oauth.testing.StubZone.StubResponse;
import ai.keycard.oauth.testing.TestClock;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class TokenRevocationConformanceTest {

    // A nonstandard path makes derivation from the issuer fail.
    private static final String REVOKE_PATH = "/custom/revoke";
    private static final URI ISSUER = URI.create("https://zone.example");
    private static final URI REVOCATION_ENDPOINT = ISSUER.resolve(REVOKE_PATH);
    private static final String CLIENT_ID = "test-client";

    @TempDir
    Path keyDirectory;

    @Test
    @DisplayName("a public client sends its id, token and default hint to the discovered endpoint")
    void aPublicClientSendsItsIdTokenAndDefaultHintToTheDiscoveredEndpoint() {
        try (StubZone zone = zone()) {
            String token = "opaque token+%&=";
            publicClient(zone).revokeToken(token);

            RecordedRequest request = onlyRevocationRequest(zone);
            assertThat(request.method()).isEqualTo("POST");
            assertThat(request.header("Content-Type")).isEqualTo("application/x-www-form-urlencoded");
            assertThat(request.header("Authorization")).isNull();
            assertThat(request.formParams())
                    .containsExactlyInAnyOrderEntriesOf(Map.of(
                            "token", List.of(token),
                            "token_type_hint", List.of("refresh_token"),
                            "client_id", List.of(CLIENT_ID)));
            assertThat(zone.requests())
                    .extracting(RecordedRequest::path)
                    .containsExactly(StubZone.DISCOVERY_PATH, REVOKE_PATH);
        }
    }

    @Test
    @DisplayName("a client id and secret use HTTP Basic")
    void aClientIdAndSecretUseHTTPBasic() {
        try (StubZone zone = zone()) {
            builder(zone)
                    .clientId("client:id")
                    .clientSecret("test+secret")
                    .build()
                    .revokeToken("token");

            RecordedRequest request = onlyRevocationRequest(zone);
            assertThat(request.header("Authorization")).isEqualTo(BasicAuth.header("client%3Aid", "test%2Bsecret"));
            assertThat(request.formParams()).containsOnlyKeys("token", "token_type_hint");
        }
    }

    @Test
    @DisplayName("a private-key JWT credential sends the zone issuer as the sole audience")
    void aPrivateKeyJWTCredentialSendsTheZoneIssuerAsTheSoleAudience() throws Exception {
        try (StubZone zone = zone()) {
            WebIdentity identity = WebIdentity.builder()
                    .clientId(CLIENT_ID)
                    .storageDir(keyDirectory)
                    .build();
            TokenRevocationClient.builder(URI.create(ISSUER + "/"))
                    .transport(transport(zone))
                    .credential(new HeaderSigningCredential(identity))
                    .build()
                    .revokeToken("token");

            RecordedRequest request = onlyRevocationRequest(zone);
            assertThat(request.header("X-Test-Auth")).isEqualTo("present");
            Map<String, List<String>> form = request.formParams();
            assertThat(form).containsOnlyKeys("token", "token_type_hint", "client_assertion", "client_assertion_type");
            assertThat(form.get("client_assertion_type")).containsExactly(TokenTypes.JWT_BEARER_ASSERTION);
            assertThat(form.get("client_assertion")).hasSize(1);
            SignedJWT assertion = SignedJWT.parse(form.get("client_assertion").get(0));
            RSAKey key = (RSAKey) identity.publicJwks().getKeys().get(0);
            assertThat(assertion.verify(new RSASSAVerifier(key))).isTrue();
            assertThat(assertion.getJWTClaimsSet().getAudience()).containsExactly(ISSUER.toString());
        }
    }

    @Test
    @DisplayName("an explicit hint is sent unchanged")
    void anExplicitHintIsSentUnchanged() {
        try (StubZone zone = zone()) {
            publicClient(zone).revokeToken("token", "custom+token hint");

            assertThat(onlyRevocationRequest(zone).formParams().get("token_type_hint"))
                    .containsExactly("custom+token hint");
        }
    }

    @ParameterizedTest
    @CsvSource({"known,''", "unknown,''", "expired,''", "invalid,''", "already-revoked,''", "known,not JSON"})
    @DisplayName("HTTP 200 succeeds without parsing a response body")
    void httpSucceedsWithoutParsingAResponseBody(String token, String body) {
        try (StubZone zone = zone()) {
            zone.respond("POST", REVOKE_PATH, new StubResponse(200, Map.of(), body));

            publicClient(zone).revokeToken(token);

            assertThat(onlyRevocationRequest(zone).formParams().get("token")).containsExactly(token);
        }
    }

    @Test
    @DisplayName("HTTP 204 fails")
    void httpFails() {
        try (StubZone zone = zone()) {
            zone.respond("POST", REVOKE_PATH, new StubResponse(204, Map.of(), ""));

            assertThatThrownBy(() -> publicClient(zone).revokeToken("token"))
                    .isInstanceOfSatisfying(
                            HttpStatusException.class,
                            e -> assertThat(e.status()).isEqualTo(204));
            assertThat(zone.requests(REVOKE_PATH)).hasSize(1);
        }
    }

    @Test
    @DisplayName("missing revocation endpoint fails without a fallback request")
    void missingRevocationEndpointFailsWithoutAFallbackRequest() {
        try (StubZone zone = StubZone.start()) {
            serveMetadataWithoutRevocation(zone);
            assertThatThrownBy(() -> publicClient(zone).revokeToken("token"))
                    .isInstanceOfSatisfying(ConfigurationException.class, e -> {
                        assertThat(e).hasMessageContaining("revocation_endpoint");
                        assertThat(e.retryable()).isFalse();
                    });
            assertThat(zone.requests()).extracting(RecordedRequest::path).containsExactly(StubZone.DISCOVERY_PATH);
        }
    }

    @ParameterizedTest
    @CsvSource({
        "401,invalid_client,false",
        "400,invalid_grant,true",
        "400,unsupported_token_type,true",
        "429,invalid_client,true",
        "503,invalid_client,true"
    })
    @DisplayName("OAuth errors preserve status, code and description and follow base retryability")
    void oauthErrorsPreserveStatusCodeAndDescriptionAndFollowBaseRetryability(
            int status, String code, boolean retryable) {
        try (StubZone zone = zone()) {
            zone.respond("POST", REVOKE_PATH, status, errorBody(code, "server explanation"));

            assertOAuthError(publicClient(zone), "token", status, code, "server explanation", retryable);
            onlyRevocationRequest(zone);
        }
    }

    @Test
    @DisplayName("a transport failure or 5xx is retryable without an automatic retry")
    void aTransportFailureOrXxIsRetryableWithoutAnAutomaticRetry() {
        try (StubZone zone = zone()) {
            zone.respond("POST", REVOKE_PATH, new StubResponse(503, Map.of(), "unavailable"));
            TokenRevocationClient client = publicClient(zone);

            assertThatThrownBy(() -> client.revokeToken("token"))
                    .isInstanceOfSatisfying(HttpStatusException.class, e -> {
                        assertThat(e.status()).isEqualTo(503);
                        assertThat(e.retryable()).isTrue();
                    });
            onlyRevocationRequest(zone);

            AuthorizationServerMetadata metadata = AuthorizationServerDiscovery.builder()
                    .transport(transport(zone))
                    .build()
                    .discover(ISSUER);
            AtomicInteger attempts = new AtomicInteger();
            Duration timeout = Duration.ofSeconds(3);
            TokenRevocationClient offline = TokenRevocationClient.builder(metadata)
                    .clientId(CLIENT_ID)
                    .fetchTimeout(timeout)
                    .transport(request -> {
                        attempts.incrementAndGet();
                        assertThat(request.uri()).isEqualTo(REVOCATION_ENDPOINT);
                        assertThat(request.timeout()).isEqualTo(timeout);
                        throw new NetworkException("connection failed", new IOException("connection failed"));
                    })
                    .build();

            assertThatThrownBy(() -> offline.revokeToken("token"))
                    .isInstanceOfSatisfying(
                            NetworkException.class,
                            e -> assertThat(e.retryable()).isTrue());
            assertThat(attempts).hasValue(1);
        }
    }

    @Test
    @DisplayName("conflicting or unsupported authentication fails before any request")
    void conflictingOrUnsupportedAuthenticationFailsBeforeAnyRequest() {
        try (StubZone zone = zone()) {
            Credential credential = ClientSecret.of(CLIENT_ID, "test-secret");
            assertThatThrownBy(() -> builder(zone)
                            .credential(credential)
                            .clientId(CLIENT_ID)
                            .build())
                    .isInstanceOf(ConfigurationException.class);
            assertThatThrownBy(() -> builder(zone)
                            .credential(credential)
                            .clientSecret("test-secret")
                            .build())
                    .isInstanceOf(ConfigurationException.class);
            assertThatThrownBy(() -> builder(zone)
                            .credential(context -> TokenExchangeRequest.builder(context.subjectToken())
                                    .build())
                            .build())
                    .isInstanceOf(ConfigurationException.class);
            assertThatThrownBy(() -> builder(zone).clientSecret("test-secret").build())
                    .isInstanceOf(ConfigurationException.class);
            assertThat(zone.requests()).isEmpty();
        }
    }

    @Test
    @DisplayName("pre-discovered metadata bypasses discovery")
    void preDiscoveredMetadataBypassesDiscovery() {
        try (StubZone zone = zone()) {
            TokenRevocationClient.builder(metadata(REVOCATION_ENDPOINT))
                    .clientId(CLIENT_ID)
                    .transport(transport(zone))
                    .build()
                    .revokeToken("token");

            assertThat(zone.requests()).extracting(RecordedRequest::path).containsExactly(REVOKE_PATH);
        }
    }

    @Test
    @DisplayName("a missing or empty token fails before any request")
    void aMissingOrEmptyTokenFailsBeforeAnyRequest() {
        try (StubZone zone = zone()) {
            TokenRevocationClient client = publicClient(zone);

            assertThatThrownBy(() -> client.revokeToken(""))
                    .isInstanceOfSatisfying(
                            ConfigurationException.class,
                            e -> assertThat(e.retryable()).isFalse());
            assertThatThrownBy(() -> client.revokeToken(null)).isInstanceOf(ConfigurationException.class);
            assertThat(zone.requests()).isEmpty();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"invalid_grant", "unsupported_token_type"})
    @DisplayName("invalid_grant and unsupported_token_type are retryable per base")
    void invalidGrantAndUnsupportedTokenTypeAreRetryablePerBase(String code) {
        try (StubZone zone = zone()) {
            zone.respond("POST", REVOKE_PATH, 400, errorBody(code, "denied"));

            assertOAuthError(publicClient(zone), "token", 400, code, "denied", true);
        }
    }

    @Test
    @DisplayName("HTTP 400 for an exchanged access token preserves unsupported_token_type")
    void httpForAnExchangedAccessTokenPreservesUnsupportedTokenType() throws JOSEException {
        try (StubZone zone = zone()) {
            JWTClaimsSet claims = new JWTClaimsSet.Builder()
                    .issuer(ISSUER.toString())
                    .claim("sid", "session")
                    .claim("act", Map.of("sub", "actor"))
                    .build();
            assertUnsupportedToken(zone, jwt("at+jwt", claims), "exchanged access token");
        }
    }

    @Test
    @DisplayName("HTTP 400 for an access token without a session preserves unsupported_token_type")
    void httpForAnAccessTokenWithoutASessionPreservesUnsupportedTokenType() throws JOSEException {
        try (StubZone zone = zone()) {
            JWTClaimsSet claims =
                    new JWTClaimsSet.Builder().issuer(ISSUER.toString()).build();
            assertUnsupportedToken(zone, jwt("at+jwt", claims), "access token has no sid");
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"at+jwt", "vnd.kc.rt+jwt"})
    @DisplayName("HTTP 400 for a recognized token from another issuer preserves unsupported_token_type")
    void httpForARecognizedTokenFromAnotherIssuerPreservesUnsupportedTokenType(String type) throws JOSEException {
        try (StubZone zone = zone()) {
            JWTClaimsSet claims = new JWTClaimsSet.Builder()
                    .issuer("https://other.example")
                    .claim("sid", "session")
                    .build();
            assertUnsupportedToken(zone, jwt(type, claims), "issuer does not match");
        }
    }

    @Test
    @DisplayName("workload identity sends its original assertion")
    void forwardsWorkloadAssertion() throws JOSEException {
        try (StubZone zone = zone()) {
            String assertion = jwt(
                    "JWT",
                    new JWTClaimsSet.Builder().audience("workload-audience").build());
            builder(zone)
                    .credential(WorkloadIdentity.builder(() -> assertion)
                            .clientId(CLIENT_ID)
                            .build())
                    .build()
                    .revokeToken("token");

            Map<String, List<String>> form = onlyRevocationRequest(zone).formParams();
            assertThat(form.get("client_assertion")).containsExactly(assertion);
            assertThat(form.get("client_id")).containsExactly(CLIENT_ID);
        }
    }

    @Test
    @DisplayName("cached discovery honors Retry-After and reuses metadata once it succeeds")
    void pacesAndCachesDiscovery() {
        try (StubZone zone = zone()) {
            TestClock clock = TestClock.start();
            zone.respond("GET", StubZone.DISCOVERY_PATH, new StubResponse(503, Map.of("Retry-After", "5"), ""));
            TokenRevocationClient client =
                    builder(zone).clock(clock).clientId(CLIENT_ID).build();

            assertThatThrownBy(() -> client.revokeToken("first")).isInstanceOf(HttpStatusException.class);
            serveRevocationMetadata(zone);
            clock.advance(Duration.ofMillis(4999));
            assertThatThrownBy(() -> client.revokeToken("second")).isInstanceOf(HttpStatusException.class);
            assertThat(zone.requests()).extracting(RecordedRequest::path).containsExactly(StubZone.DISCOVERY_PATH);

            clock.advance(Duration.ofMillis(1));
            client.revokeToken("third");
            client.revokeToken("fourth");
            assertThat(zone.requests())
                    .extracting(RecordedRequest::path)
                    .containsExactly(StubZone.DISCOVERY_PATH, StubZone.DISCOVERY_PATH, REVOKE_PATH, REVOKE_PATH);
        }
    }

    @Test
    @DisplayName("discovery can pick up a newly advertised revocation endpoint after the negative TTL")
    void missingEndpointExpires() {
        try (StubZone zone = StubZone.start()) {
            serveMetadataWithoutRevocation(zone);
            TestClock clock = TestClock.start();
            TokenRevocationClient client = builder(zone)
                    .clock(clock)
                    .negativeTtl(Duration.ofSeconds(5))
                    .clientId(CLIENT_ID)
                    .build();

            assertThatThrownBy(() -> client.revokeToken("token")).isInstanceOf(ConfigurationException.class);
            serveRevocationMetadata(zone);
            zone.respond("POST", REVOKE_PATH, new StubResponse(200, Map.of(), ""));
            clock.advance(Duration.ofMillis(4999));
            assertThatThrownBy(() -> client.revokeToken("token")).isInstanceOf(ConfigurationException.class);
            assertThat(zone.requests()).extracting(RecordedRequest::path).containsExactly(StubZone.DISCOVERY_PATH);

            clock.advance(Duration.ofMillis(1));
            client.revokeToken("token");
            assertThat(zone.requests())
                    .extracting(RecordedRequest::path)
                    .containsExactly(StubZone.DISCOVERY_PATH, StubZone.DISCOVERY_PATH, REVOKE_PATH);
        }
    }

    @Test
    @DisplayName("revocation rejects non-loopback HTTP endpoints in discovered and supplied metadata")
    void rejectsCleartextRevocationEndpoint() {
        try (StubZone zone = StubZone.start()) {
            URI insecureEndpoint = URI.create("http://zone.example" + REVOKE_PATH);
            AuthorizationServerDiscoveryConformanceTest.serve(
                    zone, Map.of("issuer", ISSUER.toString(), "revocation_endpoint", insecureEndpoint.toString()));
            for (TokenRevocationClient.Builder builder : List.of(
                    builder(zone),
                    TokenRevocationClient.builder(metadata(insecureEndpoint)).transport(transport(zone)))) {
                TokenRevocationClient client =
                        builder.clientId(CLIENT_ID).clientSecret("test-secret").build();
                assertThatThrownBy(() -> client.revokeToken("token"))
                        .isInstanceOf(ConfigurationException.class)
                        .hasMessageContaining("revocation_endpoint must be an HTTPS URL");
            }
            assertThat(zone.requests()).extracting(RecordedRequest::path).containsExactly(StubZone.DISCOVERY_PATH);
        }
    }

    @Test
    @DisplayName("revocation rejects a non-loopback HTTP issuer before making requests")
    void rejectsCleartextIssuer() {
        URI issuer = URI.create("http://zone.example");
        assertThatThrownBy(() -> TokenRevocationClient.builder(issuer))
                .isInstanceOf(ConfigurationException.class)
                .hasMessageContaining("issuer must be an HTTPS URL");
        assertThatThrownBy(() -> TokenRevocationClient.builder(metadata(issuer, REVOCATION_ENDPOINT)))
                .isInstanceOf(ConfigurationException.class)
                .hasMessageContaining("issuer must be an HTTPS URL");
    }

    @Test
    @DisplayName("revocation sends requests to HTTP loopback issuers and endpoints")
    void revokesOnLoopback() {
        try (StubZone zone = StubZone.start()) {
            zone.respond("POST", REVOKE_PATH, 200, "");
            for (String host : List.of("localhost", "127.0.0.1")) {
                URI issuer = URI.create("http://" + host + ":" + zone.issuer().getPort());
                URI endpoint = issuer.resolve(REVOKE_PATH);
                AuthorizationServerDiscoveryConformanceTest.serve(
                        zone, Map.of("issuer", issuer.toString(), "revocation_endpoint", endpoint.toString()));

                TokenRevocationClient.builder(issuer)
                        .clientId(CLIENT_ID)
                        .build()
                        .revokeToken("token");
                TokenRevocationClient.builder(metadata(issuer, endpoint))
                        .clientId(CLIENT_ID)
                        .build()
                        .revokeToken("token");
            }
            assertThat(zone.requests())
                    .extracting(RecordedRequest::path)
                    .containsExactly(
                            StubZone.DISCOVERY_PATH,
                            REVOKE_PATH,
                            REVOKE_PATH,
                            StubZone.DISCOVERY_PATH,
                            REVOKE_PATH,
                            REVOKE_PATH);
        }
    }

    @Test
    @DisplayName("the revocation client rejects a JDK transport configured to follow redirects")
    void rejectsRedirectFollowingHttpClient() {
        HttpClient http = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.ALWAYS)
                .build();
        assertThatThrownBy(() -> TokenRevocationClient.builder(ISSUER).httpClient(http))
                .isInstanceOf(ConfigurationException.class)
                .hasMessageContaining("redirects to be disabled");
    }

    private static StubZone zone() {
        StubZone zone = StubZone.start();
        serveRevocationMetadata(zone);
        return zone.respond("POST", REVOKE_PATH, new StubResponse(200, Map.of(), ""));
    }

    private static void serveRevocationMetadata(StubZone zone) {
        AuthorizationServerDiscoveryConformanceTest.serve(
                zone, Map.of("issuer", ISSUER.toString(), "revocation_endpoint", REVOCATION_ENDPOINT.toString()));
    }

    private static void serveMetadataWithoutRevocation(StubZone zone) {
        AuthorizationServerDiscoveryConformanceTest.serve(zone, Map.of("issuer", ISSUER.toString()));
    }

    private static TokenRevocationClient publicClient(StubZone zone) {
        return builder(zone).clientId(CLIENT_ID).build();
    }

    private static TokenRevocationClient.Builder builder(StubZone zone) {
        return TokenRevocationClient.builder(ISSUER).transport(transport(zone));
    }

    private static AuthorizationServerMetadata metadata(URI endpoint) {
        return metadata(ISSUER, endpoint);
    }

    private static AuthorizationServerMetadata metadata(URI issuer, URI endpoint) {
        return new AuthorizationServerMetadata(
                issuer, null, null, null, null, null, null, null, endpoint, List.of(), List.of(), List.of(), List.of(),
                Map.of());
    }

    private static KeycardHttpTransport transport(StubZone zone) {
        KeycardHttpTransport http = KeycardHttpTransport.create();
        // Keep HTTPS URLs at the SDK boundary and deliver those requests to the loopback stub.
        return request -> {
            URI path = ISSUER.relativize(request.uri());
            assertThat(path.isAbsolute()).isFalse();
            return http.send(new TransportRequest(
                    request.method(),
                    zone.issuer().resolve(path),
                    request.headers(),
                    request.body(),
                    request.timeout()));
        };
    }

    private static RecordedRequest onlyRevocationRequest(StubZone zone) {
        List<RecordedRequest> requests = zone.requests(REVOKE_PATH);
        assertThat(requests).hasSize(1);
        return requests.get(0);
    }

    private static String errorBody(String code, String description) {
        return JSONObjectUtils.toJSONString(Map.of("error", code, "error_description", description));
    }

    private static void assertOAuthError(
            TokenRevocationClient client,
            String token,
            int status,
            String code,
            String description,
            boolean retryable) {
        assertThatThrownBy(() -> client.revokeToken(token)).isInstanceOfSatisfying(OAuthErrorException.class, e -> {
            assertThat(e.status()).isEqualTo(status);
            assertThat(e.error()).isEqualTo(code);
            assertThat(e.errorDescription()).isEqualTo(description);
            assertThat(e.retryable()).isEqualTo(retryable);
        });
    }

    private static void assertUnsupportedToken(StubZone zone, String token, String description) {
        zone.respond("POST", REVOKE_PATH, 400, errorBody("unsupported_token_type", description));
        assertOAuthError(publicClient(zone), token, 400, "unsupported_token_type", description, true);
        assertThat(onlyRevocationRequest(zone).formParams().get("token")).containsExactly(token);
    }

    private static String jwt(String type, JWTClaimsSet claims) throws JOSEException {
        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.HS256)
                        .type(new JOSEObjectType(type))
                        .build(),
                claims);
        jwt.sign(new MACSigner(new byte[32]));
        return jwt.serialize();
    }

    private record HeaderSigningCredential(WebIdentity identity) implements Credential, ClientAuthenticator {

        @Override
        public TokenExchangeRequest prepareTokenExchangeRequest(TokenExchangeContext context) {
            return identity.prepareTokenExchangeRequest(context);
        }

        @Override
        public ClientAuthentication authenticate(URI issuer, URI endpoint) {
            assertThat(issuer).isEqualTo(ISSUER);
            assertThat(endpoint).isEqualTo(ISSUER);
            return new ClientAuthentication(
                    Map.of("X-Test-Auth", "present"),
                    identity.authenticate(issuer, endpoint).formFields());
        }
    }
}
