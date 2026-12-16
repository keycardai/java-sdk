package ai.keycard.oauth.conformance;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import ai.keycard.oauth.AuthorizationCodeClient;
import ai.keycard.oauth.AuthorizationServerDiscovery;
import ai.keycard.oauth.AuthorizationServerMetadata;
import ai.keycard.oauth.ClientCredentialsClient;
import ai.keycard.oauth.ClientRegistrationClient;
import ai.keycard.oauth.ClientRegistrationRequest;
import ai.keycard.oauth.ClientSecret;
import ai.keycard.oauth.ConfigurationException;
import ai.keycard.oauth.DeviceAuthorization;
import ai.keycard.oauth.DeviceAuthorizationClient;
import ai.keycard.oauth.JwksKeyring;
import ai.keycard.oauth.KeycardHttpTransport;
import ai.keycard.oauth.Pkce;
import ai.keycard.oauth.TokenExchangeClient;
import ai.keycard.oauth.TokenIntrospectionClient;
import ai.keycard.oauth.TokenRevocationClient;
import ai.keycard.oauth.TokenVerifier;
import ai.keycard.oauth.TransportRequest;
import ai.keycard.oauth.TransportResponse;
import ai.keycard.oauth.UserInfoClient;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.util.JSONObjectUtils;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BiConsumer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** base.md (spec-version 21), authorization server URLs. */
class AuthorizationServerHttpsConformanceTest {
    private static final URI ISSUER = URI.create("https://zone.example");
    private static final URI CLEARTEXT = URI.create("http://zone.example");
    private static final URI REDIRECT = URI.create("http://127.0.0.1:3999/callback");
    private static final String DISCOVERY = AuthorizationServerDiscovery.WELL_KNOWN_PATH;
    private static final ClientSecret CLIENT = ClientSecret.of("client", "test-secret");
    private static final DeviceAuthorization DEVICE = new DeviceAuthorization(
            "device",
            "code",
            ISSUER.resolve("/verify"),
            null,
            Duration.ofMinutes(10),
            Duration.ofSeconds(5),
            Instant.MAX);

    private static final List<Operation> OPERATIONS = List.of(
            new Operation(
                    "token exchange",
                    "token_endpoint",
                    (issuer, http) -> exchange(issuer, http).exchangeToken("subject", null)),
            new Operation(
                    "impersonation",
                    "token_endpoint",
                    (issuer, http) -> exchange(issuer, http).impersonate("user", ISSUER)),
            new Operation(
                    "client credentials",
                    "token_endpoint",
                    (issuer, http) -> ClientCredentialsClient.builder(issuer)
                            .credential(CLIENT)
                            .transport(http)
                            .build()
                            .requestToken()),
            new Operation(
                    "device authorization",
                    "device_authorization_endpoint",
                    (issuer, http) -> device(issuer, http).requestDeviceAuthorization(List.of(), List.of())),
            new Operation(
                    "device poll",
                    "token_endpoint",
                    (issuer, http) -> device(issuer, http).pollOnce(DEVICE)),
            new Operation(
                    "authorization code",
                    "token_endpoint",
                    (issuer, http) -> authorizationCode(issuer, http)
                            .exchangeCode("code", Pkce.generate().codeVerifier(), REDIRECT)),
            new Operation(
                    "refresh",
                    "token_endpoint",
                    (issuer, http) -> authorizationCode(issuer, http).refresh("refresh", List.of(), List.of())),
            new Operation(
                    "authorize URL",
                    "authorization_endpoint",
                    (issuer, http) -> assertThat(authorizationCode(issuer, http)
                                    .authorizeUrl(REDIRECT, Pkce.generate(), null, List.of(), List.of()))
                            .hasScheme(issuer.getScheme())
                            .hasHost(issuer.getHost())
                            .hasPath("/authorization_endpoint")),
            new Operation(
                    "JWKS",
                    "jwks_uri",
                    (issuer, http) ->
                            JwksKeyring.builder().transport(http).build().resolve(issuer, "key", "RS256")),
            new Operation(
                    "registration",
                    "registration_endpoint",
                    (issuer, http) -> ClientRegistrationClient.builder(issuer)
                            .transport(http)
                            .build()
                            .register(ClientRegistrationRequest.builder()
                                    .redirectUris(REDIRECT)
                                    .build())),
            new Operation(
                    "userinfo",
                    "userinfo_endpoint",
                    (issuer, http) -> UserInfoClient.builder(issuer)
                            .transport(http)
                            .build()
                            .userInfo("access")),
            new Operation(
                    "revocation",
                    "revocation_endpoint",
                    (issuer, http) -> TokenRevocationClient.builder(issuer)
                            .clientId("client")
                            .transport(http)
                            .build()
                            .revokeToken("token")),
            new Operation(
                    "introspection",
                    "introspection_endpoint",
                    (issuer, http) -> TokenIntrospectionClient.builder(issuer)
                            .credential(CLIENT)
                            .transport(http)
                            .build()
                            .introspectToken("token")));

    @Test
    @DisplayName("row 12: every capability rejects a non-loopback HTTP issuer before any request")
    void rejectsNonLoopbackIssuer() {
        KeycardHttpTransport noRequests = request -> {
            throw new AssertionError("unexpected request: " + request.uri());
        };
        for (Operation operation : OPERATIONS) {
            assertThatThrownBy(() -> operation.invoke().accept(CLEARTEXT, noRequests))
                    .as(operation.name())
                    .isInstanceOf(ConfigurationException.class)
                    .hasMessageContaining("issuer");
        }
        assertThatThrownBy(() -> AuthorizationServerDiscovery.builder()
                        .transport(noRequests)
                        .build()
                        .discover(CLEARTEXT))
                .isInstanceOf(ConfigurationException.class)
                .hasMessageContaining("issuer");
        assertThatThrownBy(() ->
                        TokenVerifier.builder(CLEARTEXT).transport(noRequests).build())
                .isInstanceOf(ConfigurationException.class)
                .hasMessageContaining("issuer");
        assertThatThrownBy(() -> DeviceAuthorizationClient.builder(new AuthorizationServerMetadata(
                        CLEARTEXT, null, null, null, null, null, null, null, List.of(), List.of(), List.of(),
                        Map.of())))
                .isInstanceOf(ConfigurationException.class)
                .hasMessageContaining("issuer");
    }

    @Test
    @DisplayName("row 12a: every capability rejects a non-loopback HTTP endpoint before using it")
    void rejectsNonLoopbackEndpoint() {
        for (Operation operation : OPERATIONS) {
            List<URI> requests = new ArrayList<>();
            Map<String, Object> metadata = metadata(ISSUER);
            metadata.put(
                    operation.field(),
                    CLEARTEXT.resolve("/" + operation.field()).toString());

            assertThatThrownBy(() -> operation.invoke().accept(ISSUER, request -> {
                        requests.add(request.uri());
                        return response(JSONObjectUtils.toJSONString(metadata));
                    }))
                    .as(operation.name())
                    .isInstanceOf(ConfigurationException.class)
                    .hasMessageContaining(operation.field());
            assertThat(requests).as(operation.name()).containsExactly(ISSUER.resolve(DISCOVERY));
        }
        assertThatThrownBy(() -> AuthorizationCodeClient.buildAuthorizeUrl(
                        CLEARTEXT.resolve("/authorize"),
                        "client",
                        REDIRECT,
                        Pkce.generate(),
                        null,
                        List.of(),
                        List.of()))
                .isInstanceOf(ConfigurationException.class)
                .hasMessageContaining("authorization_endpoint");
    }

    @Test
    @DisplayName("row 12b: every capability uses HTTP loopback issuers and their endpoints")
    void acceptsLoopbackIssuersAndEndpoints() throws Exception {
        String jwks =
                new JWKSet(new RSAKeyGenerator(2048).keyID("key").generate().toPublicJWK()).toString();
        for (String origin :
                List.of("http://localhost:8080", "http://127.0.0.1", "http://[::1]:3000", "http://127.42.1.9")) {
            URI issuer = URI.create(origin);
            for (Operation operation : OPERATIONS) {
                List<URI> requests = new ArrayList<>();
                operation.invoke().accept(issuer, request -> {
                    requests.add(request.uri());
                    return loopbackResponse(issuer, request, jwks);
                });
                List<URI> expected = operation.field().equals("authorization_endpoint")
                        ? List.of(issuer.resolve(DISCOVERY))
                        : List.of(issuer.resolve(DISCOVERY), issuer.resolve("/" + operation.field()));
                assertThat(requests).as("%s: %s", origin, operation.name()).containsExactlyElementsOf(expected);
            }
        }
    }

    private static Map<String, Object> metadata(URI issuer) {
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("issuer", issuer.toString());
        for (Operation operation : OPERATIONS) {
            metadata.put(
                    operation.field(), issuer.resolve("/" + operation.field()).toString());
        }
        return metadata;
    }

    private static TransportResponse loopbackResponse(URI issuer, TransportRequest request, String jwks) {
        return response(
                switch (request.uri().getPath()) {
                    case DISCOVERY -> JSONObjectUtils.toJSONString(metadata(issuer));
                    case "/token_endpoint" -> "{\"access_token\":\"access\",\"token_type\":\"Bearer\"}";
                    case "/device_authorization_endpoint" ->
                        JSONObjectUtils.toJSONString(Map.of(
                                "device_code",
                                "device",
                                "user_code",
                                "code",
                                "verification_uri",
                                issuer.resolve("/verify").toString(),
                                "expires_in",
                                600));
                    case "/jwks_uri" -> jwks;
                    case "/registration_endpoint" -> "{\"client_id\":\"client\"}";
                    case "/userinfo_endpoint" -> "{\"sub\":\"user\"}";
                    case "/revocation_endpoint" -> "";
                    case "/introspection_endpoint" -> "{\"active\":false}";
                    default -> throw new AssertionError("unexpected request: " + request.uri());
                });
    }

    private static TransportResponse response(String body) {
        return new TransportResponse(200, Map.of(), body);
    }

    private static TokenExchangeClient exchange(URI issuer, KeycardHttpTransport http) {
        return TokenExchangeClient.builder(issuer)
                .credential(CLIENT)
                .transport(http)
                .build();
    }

    private static DeviceAuthorizationClient device(URI issuer, KeycardHttpTransport http) {
        return DeviceAuthorizationClient.builder(issuer)
                .clientId("client")
                .transport(http)
                .build();
    }

    private static AuthorizationCodeClient authorizationCode(URI issuer, KeycardHttpTransport http) {
        return AuthorizationCodeClient.builder(issuer)
                .clientId("client")
                .transport(http)
                .build();
    }

    private record Operation(String name, String field, BiConsumer<URI, KeycardHttpTransport> invoke) {}
}
