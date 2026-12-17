package ai.keycard.oauth.conformance;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.params.provider.Arguments.arguments;

import ai.keycard.oauth.AuthorizationCodeClient;
import ai.keycard.oauth.AuthorizationServerDiscovery;
import ai.keycard.oauth.ClientCredentialsClient;
import ai.keycard.oauth.ClientRegistrationClient;
import ai.keycard.oauth.ClientSecret;
import ai.keycard.oauth.ConfigurationException;
import ai.keycard.oauth.DeviceAuthorizationClient;
import ai.keycard.oauth.HttpStatusException;
import ai.keycard.oauth.JwksException;
import ai.keycard.oauth.JwksKeyring;
import ai.keycard.oauth.KeycardHttpTransport;
import ai.keycard.oauth.TokenExchangeClient;
import ai.keycard.oauth.TokenIntrospectionClient;
import ai.keycard.oauth.TokenRevocationClient;
import ai.keycard.oauth.TokenVerifier;
import ai.keycard.oauth.UserInfoClient;
import ai.keycard.oauth.testing.StubZone;
import ai.keycard.oauth.testing.StubZone.StubResponse;
import java.net.URI;
import java.net.http.HttpClient;
import java.util.Map;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/** base.md (spec-version 22), Unit Tests table. */
class AuthorizationServerRedirectsConformanceTest {

    private static final URI ISSUER = URI.create("https://zone.example");
    private static final String TARGET = "/redirect-target";

    @ParameterizedTest(name = "{0}")
    @MethodSource("httpClientOptions")
    @DisplayName("row 12c: authorization-server HTTP client options require redirects to be disabled")
    void requiresRedirectsDisabled(String option, Consumer<HttpClient> configure) {
        assertThatCode(() -> configure.accept(client(HttpClient.Redirect.NEVER)))
                .doesNotThrowAnyException();
        assertThatThrownBy(() -> configure.accept(client(HttpClient.Redirect.NORMAL)))
                .isInstanceOf(ConfigurationException.class)
                .hasMessageContaining("HttpClient.Redirect.NEVER");
        assertThatThrownBy(() -> configure.accept(client(HttpClient.Redirect.ALWAYS)))
                .isInstanceOf(ConfigurationException.class)
                .hasMessageContaining("HttpClient.Redirect.NEVER");
    }

    private static Stream<Arguments> httpClientOptions() {
        return Stream.of(
                option("KeycardHttpTransport", KeycardHttpTransport::of),
                option(
                        "AuthorizationServerDiscovery",
                        client -> AuthorizationServerDiscovery.builder().httpClient(client)),
                option(
                        "AuthorizationCodeClient",
                        client -> AuthorizationCodeClient.builder(ISSUER).httpClient(client)),
                option(
                        "ClientCredentialsClient",
                        client -> ClientCredentialsClient.builder(ISSUER).httpClient(client)),
                option(
                        "ClientRegistrationClient",
                        client -> ClientRegistrationClient.builder(ISSUER).httpClient(client)),
                option(
                        "DeviceAuthorizationClient",
                        client -> DeviceAuthorizationClient.builder(ISSUER).httpClient(client)),
                option("JwksKeyring", client -> JwksKeyring.builder().httpClient(client)),
                option(
                        "TokenExchangeClient",
                        client -> TokenExchangeClient.builder(ISSUER).httpClient(client)),
                option(
                        "TokenIntrospectionClient",
                        client -> TokenIntrospectionClient.builder(ISSUER).httpClient(client)),
                option(
                        "TokenRevocationClient",
                        client -> TokenRevocationClient.builder(ISSUER).httpClient(client)),
                option("TokenVerifier", client -> TokenVerifier.builder(ISSUER).httpClient(client)),
                option(
                        "UserInfoClient",
                        client -> UserInfoClient.builder(ISSUER).httpClient(client)));
    }

    @ParameterizedTest(name = "invalid gzip body: {0}")
    @ValueSource(booleans = {false, true})
    @DisplayName("row 12c: discovery reports HTTP 302 without following the HTTPS location")
    void discoveryReturnsRedirectError(boolean invalidGzipBody) {
        try (StubZone zone = StubZone.start()) {
            zone.respond("GET", StubZone.DISCOVERY_PATH, redirect(zone, invalidGzipBody));
            AuthorizationServerDiscovery discovery = AuthorizationServerDiscovery.builder()
                    .httpClient(client(HttpClient.Redirect.NEVER))
                    .build();
            assertThatThrownBy(() -> discovery.discover(zone.issuer()))
                    .isInstanceOfSatisfying(
                            HttpStatusException.class,
                            error -> assertThat(error.status()).isEqualTo(302));
            assertThat(zone.requests(TARGET)).isEmpty();
        }
    }

    @ParameterizedTest(name = "invalid gzip body: {0}")
    @ValueSource(booleans = {false, true})
    @DisplayName("row 12c: a token request reports HTTP 302 without following the HTTPS location")
    void tokenReturnsRedirectError(boolean invalidGzipBody) {
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            zone.respond("POST", StubZone.TOKEN_PATH, redirect(zone, invalidGzipBody));
            ClientCredentialsClient credentials = ClientCredentialsClient.builder(zone.issuer())
                    .credential(ClientSecret.of("client", "secret"))
                    .build();
            assertThatThrownBy(credentials::requestToken)
                    .isInstanceOfSatisfying(
                            HttpStatusException.class,
                            error -> assertThat(error.status()).isEqualTo(302));
            assertThat(zone.requests(TARGET)).isEmpty();
        }
    }

    @ParameterizedTest(name = "invalid gzip body: {0}")
    @ValueSource(booleans = {false, true})
    @DisplayName("row 12c: a JWKS request preserves the HTTP 302 error without following the HTTPS location")
    void jwksPreservesRedirectError(boolean invalidGzipBody) {
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            zone.respond("GET", StubZone.JWKS_PATH, redirect(zone, invalidGzipBody));
            JwksKeyring keyring = JwksKeyring.builder().build();
            assertThatThrownBy(() -> keyring.resolve(zone.issuer(), "kid"))
                    .isInstanceOf(JwksException.Fetch.class)
                    .cause()
                    .isInstanceOfSatisfying(
                            HttpStatusException.class,
                            error -> assertThat(error.status()).isEqualTo(302));
            assertThat(zone.requests(TARGET)).isEmpty();
        }
    }

    private static Arguments option(String name, Consumer<HttpClient> configure) {
        return arguments(name, configure);
    }

    private static HttpClient client(HttpClient.Redirect policy) {
        return HttpClient.newBuilder().followRedirects(policy).build();
    }

    private static StubResponse redirect(StubZone zone, boolean invalidGzipBody) {
        String location = "https://" + zone.issuer().getAuthority() + TARGET;
        if (invalidGzipBody) {
            return new StubResponse(302, Map.of("Location", location, "Content-Encoding", "gzip"), "not gzip");
        }
        return new StubResponse(302, Map.of("Location", location), "");
    }
}
