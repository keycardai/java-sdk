package ai.keycard.oauth.conformance;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import ai.keycard.oauth.AuthorizationServerDiscovery;
import ai.keycard.oauth.AuthorizationServerMetadata;
import ai.keycard.oauth.AuthorizationServerMetadataCache;
import ai.keycard.oauth.ConfigurationException;
import ai.keycard.oauth.HttpStatusException;
import ai.keycard.oauth.NetworkException;
import ai.keycard.oauth.OAuthProtocolException;
import ai.keycard.oauth.testing.StubZone;
import ai.keycard.oauth.testing.TestClock;
import com.nimbusds.jose.util.JSONObjectUtils;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class AuthorizationServerDiscoveryConformanceTest {

    private final AuthorizationServerDiscovery discovery = AuthorizationServerDiscovery.create();

    @Test
    @DisplayName("cache-backed discovery paces later fetches, while standalone discovery does not")
    void cacheBackedDiscoveryPacesLaterFetchesWhileStandaloneDiscoveryDoesNot() {
        try (StubZone zone = StubZone.start()) {
            TestClock clock = TestClock.start();
            AuthorizationServerMetadataCache cache = AuthorizationServerMetadataCache.builder()
                    .discovery(discovery)
                    .clock(clock)
                    .build();
            zone.respond(
                    "GET", StubZone.DISCOVERY_PATH, new StubZone.StubResponse(503, Map.of("Retry-After", "5"), "{}"));
            assertThatThrownBy(() -> cache.get(zone.issuer())).isInstanceOf(HttpStatusException.class);
            zone.serveDiscovery();
            clock.advance(Duration.ofMillis(4999));
            assertThatThrownBy(() -> cache.get(zone.issuer())).isInstanceOf(HttpStatusException.class);
            assertThat(zone.requests(StubZone.DISCOVERY_PATH)).hasSize(1);
            assertThat(discovery.discover(zone.issuer()).issuer()).isEqualTo(zone.issuer());
            clock.advance(Duration.ofMillis(1));
            assertThat(cache.get(zone.issuer()).issuer()).isEqualTo(zone.issuer());
            assertThat(zone.requests(StubZone.DISCOVERY_PATH)).hasSize(3);
        }
    }

    @Test
    @DisplayName("valid issuer, well-formed document returns metadata with endpoints populated")
    void validIssuerWellFormedDocumentReturnsMetadataWithEndpointsPopulated() {
        try (StubZone zone = StubZone.start()) {
            serve(zone, document(zone));

            AuthorizationServerMetadata metadata = discovery.discover(zone.issuer());

            assertThat(metadata.issuer()).isEqualTo(zone.issuer());
            assertThat(metadata.tokenEndpoint()).isEqualTo(zone.url("/oauth/token"));
            assertThat(metadata.authorizationEndpoint()).isEqualTo(zone.url("/oauth/authorize"));
            assertThat(metadata.jwksUri()).isEqualTo(zone.url("/.well-known/jwks.json"));
            assertThat(metadata.registrationEndpoint()).isEqualTo(zone.url("/oauth/register"));
            assertThat(metadata.grantTypesSupported()).containsExactly("authorization_code", "client_credentials");
            assertThat(metadata.tokenEndpointAuthMethodsSupported())
                    .containsExactly("client_secret_basic", "private_key_jwt");
            assertThat(metadata.responseTypesSupported()).containsExactly("code");

            StubZone.RecordedRequest request =
                    zone.requests(StubZone.DISCOVERY_PATH).get(0);
            assertThat(request.method()).isEqualTo("GET");
            assertThat(request.header("Accept")).isEqualTo("application/json");
        }
    }

    @Test
    @DisplayName("response issuer matches the request, ignoring a trailing slash")
    void responseIssuerMatchesTheRequestIgnoringATrailingSlash() {
        try (StubZone zone = StubZone.start()) {
            Map<String, Object> doc = document(zone);
            doc.put("issuer", zone.issuer() + "/");
            serve(zone, doc);

            assertThat(discovery.discover(zone.issuer()).issuer()).isEqualTo(URI.create(zone.issuer() + "/"));
            assertThat(discovery.discover(zone.issuer() + "/")).isNotNull();
        }
    }

    @Test
    @DisplayName("response issuer does not match the request raises issuer_mismatch")
    void responseIssuerDoesNotMatchTheRequestRaisesIssuerMismatch() {
        try (StubZone zone = StubZone.start()) {
            Map<String, Object> doc = document(zone);
            doc.put("issuer", "https://other.keycard.cloud");
            serve(zone, doc);

            assertThatThrownBy(() -> discovery.discover(zone.issuer()))
                    .isInstanceOfSatisfying(OAuthProtocolException.class, e -> {
                        assertThat(e.code()).isEqualTo(OAuthProtocolException.ISSUER_MISMATCH);
                        assertThat(e.retryable()).isFalse();
                    });
        }
    }

    @Test
    @DisplayName("non-2xx response raises an HTTP error")
    void nonXxResponseRaisesAnHTTPError() {
        try (StubZone zone = StubZone.start()) {
            zone.respond("GET", StubZone.DISCOVERY_PATH, 404, "{\"error\":\"not_found\"}");

            assertThatThrownBy(() -> discovery.discover(zone.issuer()))
                    .isInstanceOfSatisfying(HttpStatusException.class, e -> {
                        assertThat(e.status()).isEqualTo(404);
                        assertThat(e.body()).contains("not_found");
                    });
        }
    }

    @Test
    @DisplayName("malformed JSON or a missing issuer raises a typed protocol error")
    void malformedJSONOrAMissingIssuerRaisesATypedProtocolError() {
        try (StubZone zone = StubZone.start()) {
            for (String body : List.of("not json", "[]", "{\"token_endpoint\":\"https://x/t\"}", "{\"issuer\":7}")) {
                zone.respond("GET", StubZone.DISCOVERY_PATH, 200, body);

                assertThatThrownBy(() -> discovery.discover(zone.issuer()))
                        .as(body)
                        .isInstanceOfSatisfying(
                                OAuthProtocolException.class,
                                e -> assertThat(e.code()).isEqualTo(OAuthProtocolException.INVALID_METADATA));
            }
        }
    }

    @Test
    @DisplayName("a mistyped standard field raises a typed protocol error")
    void aMistypedStandardFieldRaisesATypedProtocolError() {
        try (StubZone zone = StubZone.start()) {
            for (Map.Entry<String, Object> field : Map.<String, Object>of(
                            "token_endpoint",
                            42,
                            "jwks_uri",
                            "relative/path",
                            "grant_types_supported",
                            List.of(1),
                            "revocation_endpoint",
                            "relative/path",
                            "revocation_endpoint_auth_methods_supported",
                            List.of(1),
                            "introspection_endpoint",
                            "relative/path",
                            "introspection_endpoint_auth_methods_supported",
                            List.of(1))
                    .entrySet()) {
                Map<String, Object> doc = document(zone);
                doc.put(field.getKey(), field.getValue());
                serve(zone, doc);

                assertThatThrownBy(() -> discovery.discover(zone.issuer()))
                        .as(field.getKey())
                        .isInstanceOfSatisfying(
                                OAuthProtocolException.class,
                                e -> assertThat(e.code()).isEqualTo(OAuthProtocolException.INVALID_METADATA));
            }
        }
    }

    @Test
    @DisplayName("unknown fields are preserved")
    void unknownFieldsArePreserved() {
        try (StubZone zone = StubZone.start()) {
            Map<String, Object> doc = document(zone);
            doc.put("x_keycard_extension", Map.of("nested", true));
            serve(zone, doc);

            AuthorizationServerMetadata metadata = discovery.discover(zone.issuer());

            assertThat(metadata.get("x_keycard_extension")).isEqualTo(Map.of("nested", true));
            assertThat(metadata.raw()).containsKeys("issuer", "token_endpoint", "x_keycard_extension");
        }
    }

    @Test
    @DisplayName("userinfo, end_session and device_authorization endpoints are typed")
    void userinfoEndSessionAndDeviceAuthorizationEndpointsAreTyped() {
        try (StubZone zone = StubZone.start()) {
            Map<String, Object> doc = document(zone);
            doc.put("userinfo_endpoint", zone.url("/oauth/userinfo").toString());
            doc.put("end_session_endpoint", zone.url("/oauth/logout").toString());
            doc.put("device_authorization_endpoint", zone.url("/oauth/device").toString());
            serve(zone, doc);

            AuthorizationServerMetadata metadata = discovery.discover(zone.issuer());

            assertThat(metadata.userinfoEndpoint()).isEqualTo(zone.url("/oauth/userinfo"));
            assertThat(metadata.endSessionEndpoint()).isEqualTo(zone.url("/oauth/logout"));
            assertThat(metadata.deviceAuthorizationEndpoint()).isEqualTo(zone.url("/oauth/device"));
        }
    }

    @Test
    @DisplayName("omitted optional endpoints are absent, with no error")
    void omittedOptionalEndpointsAreAbsentWithNoError() {
        try (StubZone zone = StubZone.start()) {
            serve(zone, Map.of("issuer", zone.issuer().toString()));

            AuthorizationServerMetadata metadata = discovery.discover(zone.issuer());

            assertThat(metadata.userinfoEndpoint()).isNull();
            assertThat(metadata.endSessionEndpoint()).isNull();
            assertThat(metadata.deviceAuthorizationEndpoint()).isNull();
            assertThat(metadata.tokenEndpoint()).isNull();
            assertThat(metadata.grantTypesSupported()).isEmpty();
        }
    }

    @Test
    @DisplayName("revocation endpoint and authentication methods are typed")
    void revocationEndpointAndAuthenticationMethodsAreTyped() {
        try (StubZone zone = StubZone.start()) {
            URI endpoint = zone.url("/oauth/2/revoke");
            List<String> methods = List.of("client_secret_basic", "client_secret_post", "private_key_jwt", "none");
            Map<String, Object> doc = document(zone);
            doc.put("revocation_endpoint", endpoint.toString());
            doc.put("revocation_endpoint_auth_methods_supported", methods);
            serve(zone, doc);

            AuthorizationServerMetadata metadata = discovery.discover(zone.issuer());

            assertThat(metadata.revocationEndpoint()).isEqualTo(endpoint);
            assertThat(metadata.revocationEndpointAuthMethodsSupported()).containsExactlyElementsOf(methods);
            assertThat(metadata.get("revocation_endpoint")).isEqualTo(endpoint.toString());
            assertThat(metadata.get("revocation_endpoint_auth_methods_supported"))
                    .isEqualTo(methods);
        }
    }

    @Test
    @DisplayName("omitted revocation fields are absent without error")
    void omittedRevocationFieldsAreAbsentWithoutError() {
        try (StubZone zone = StubZone.start()) {
            serve(zone, document(zone));

            AuthorizationServerMetadata metadata = discovery.discover(zone.issuer());

            assertThat(metadata.revocationEndpoint()).isNull();
            assertThat(metadata.revocationEndpointAuthMethodsSupported()).isEmpty();
        }
    }

    @Test
    @DisplayName("introspection endpoint and authentication methods are typed")
    void introspectionEndpointAndAuthenticationMethodsAreTyped() {
        try (StubZone zone = StubZone.start()) {
            URI endpoint = zone.url("/oauth/2/introspect");
            List<String> methods = List.of("client_secret_basic", "client_secret_post", "private_key_jwt");
            List<String> algs = List.of("RS256", "ES256", "ES384", "ES512");
            Map<String, Object> doc = document(zone);
            doc.put("introspection_endpoint", endpoint.toString());
            doc.put("introspection_endpoint_auth_methods_supported", methods);
            doc.put("introspection_endpoint_auth_signing_alg_values_supported", algs);
            serve(zone, doc);

            AuthorizationServerMetadata metadata = discovery.discover(zone.issuer());

            assertThat(metadata.introspectionEndpoint()).isEqualTo(endpoint);
            assertThat(metadata.introspectionEndpointAuthMethodsSupported()).containsExactlyElementsOf(methods);
            assertThat(metadata.get("introspection_endpoint")).isEqualTo(endpoint.toString());
            assertThat(metadata.get("introspection_endpoint_auth_methods_supported"))
                    .isEqualTo(methods);
            assertThat(metadata.get("introspection_endpoint_auth_signing_alg_values_supported"))
                    .isEqualTo(algs);
        }
    }

    @Test
    @DisplayName("omitted introspection fields are absent without error")
    void omittedIntrospectionFieldsAreAbsentWithoutError() {
        try (StubZone zone = StubZone.start()) {
            serve(zone, document(zone));

            AuthorizationServerMetadata metadata = discovery.discover(zone.issuer());

            assertThat(metadata.introspectionEndpoint()).isNull();
            assertThat(metadata.introspectionEndpointAuthMethodsSupported()).isEmpty();
        }
    }

    @Test
    @DisplayName("contract: the well-known segment goes between the host and the issuer path (RFC 8414 §3.1)")
    void pathInsertion() {
        try (StubZone zone = StubZone.start()) {
            URI issuer = zone.url("/zones/acme");
            serve(zone, StubZone.DISCOVERY_PATH + "/zones/acme", Map.of("issuer", issuer.toString()));

            assertThat(discovery.discover(issuer).issuer()).isEqualTo(issuer);
            assertThat(discovery.discover(URI.create(issuer + "/")).issuer()).isEqualTo(issuer);
        }
    }

    @Test
    @DisplayName("errors: empty or invalid issuer input is a configuration error, before any request")
    void invalidIssuer() {
        try (StubZone zone = StubZone.start()) {
            for (String issuer : List.of(
                    "",
                    "  ",
                    "not a url",
                    "acme.keycard.cloud",
                    "ftp://acme.keycard.cloud",
                    zone.issuer() + "?zone=a",
                    zone.issuer() + "#frag")) {
                assertThatThrownBy(() -> discovery.discover(issuer))
                        .as(issuer)
                        .isInstanceOfSatisfying(
                                ConfigurationException.class,
                                e -> assertThat(e.retryable()).isFalse());
            }
            assertThat(zone.requests()).isEmpty();
        }
    }

    @Test
    @DisplayName("errors: a network failure raises a network error")
    void networkFailure() throws IOException {
        URI closed = closedPort();

        assertThatThrownBy(() -> discovery.discover(closed)).isInstanceOfSatisfying(NetworkException.class, e -> {
            assertThat(e.retryable()).isTrue();
            assertThat(e.getCause()).isInstanceOf(IOException.class);
        });
    }

    static Map<String, Object> document(StubZone zone) {
        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("issuer", zone.issuer().toString());
        doc.put("token_endpoint", zone.url("/oauth/token").toString());
        doc.put("authorization_endpoint", zone.url("/oauth/authorize").toString());
        doc.put("jwks_uri", zone.url("/.well-known/jwks.json").toString());
        doc.put("registration_endpoint", zone.url("/oauth/register").toString());
        doc.put("grant_types_supported", List.of("authorization_code", "client_credentials"));
        doc.put("token_endpoint_auth_methods_supported", List.of("client_secret_basic", "private_key_jwt"));
        doc.put("response_types_supported", List.of("code"));
        return doc;
    }

    static void serve(StubZone zone, Map<String, Object> doc) {
        serve(zone, StubZone.DISCOVERY_PATH, doc);
    }

    static void serve(StubZone zone, String path, Map<String, Object> doc) {
        zone.respond("GET", path, 200, JSONObjectUtils.toJSONString(doc));
    }

    static URI closedPort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            return URI.create("http://127.0.0.1:" + socket.getLocalPort());
        }
    }
}
