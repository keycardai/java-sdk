package ai.keycard.oauth.conformance;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import ai.keycard.oauth.ClientSecret;
import ai.keycard.oauth.OAuthErrorException;
import ai.keycard.oauth.TokenExchangeClient;
import ai.keycard.oauth.testing.StubZone;
import com.nimbusds.jose.util.JSONObjectUtils;
import java.net.URI;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** base.md (spec-version 20), Unit Tests rows 8 to 11. */
class InsufficientAuthorizationConformanceTest {

    @ParameterizedTest(name = "row {0}: HTTP {1} with {2}")
    @CsvSource({
        "8, 400, insufficient_authorization, User authorization is required for resource https://api.example.com, true, false",
        "9, 400, insufficient_authorization, User consent is required., true, false",
        "10, 429, insufficient_authorization, '', false, true",
        "10, 503, insufficient_authorization, '', false, true",
        "11, 400, access_denied, '', false, false"
    })
    void rows8To11(int row, int status, String errorCode, String description, boolean matches, boolean retryable) {
        assertClassification(status, errorCode, description, matches, retryable);
    }

    @Test
    void nonstandardStatusIsRetryable() {
        assertClassification(600, "insufficient_authorization", "", false, true);
    }

    private void assertClassification(
            int status, String errorCode, String description, boolean matches, boolean retryable) {
        URI resource = URI.create("https://api.example.com");
        String uri = "https://auth.example.com/error";
        String body = JSONObjectUtils.toJSONString(
                Map.of("error", errorCode, "error_description", description, "error_uri", uri, "reason", "denied"));

        for (boolean impersonate : new boolean[] {false, true}) {
            try (StubZone zone = StubZone.start().serveDiscovery()) {
                zone.respond("POST", StubZone.TOKEN_PATH, status, body);
                TokenExchangeClient client = TokenExchangeClient.builder(zone.issuer())
                        .credential(ClientSecret.of("client", "secret"))
                        .build();

                assertThatThrownBy(() -> {
                            if (impersonate) {
                                client.impersonate("user-1", resource);
                            } else {
                                client.exchangeToken("subject", resource);
                            }
                        })
                        .isExactlyInstanceOf(OAuthErrorException.class)
                        .isInstanceOfSatisfying(OAuthErrorException.class, error -> {
                            assertThat(error.status()).isEqualTo(status);
                            assertThat(error.error()).isEqualTo(errorCode);
                            assertThat(error.errorDescription()).isEqualTo(description);
                            assertThat(error.errorUri()).isEqualTo(uri);
                            assertThat(error.reason()).isEqualTo("denied");
                            assertThat(error.isInsufficientAuthorization()).isEqualTo(matches);
                            assertThat(error.retryable()).isEqualTo(retryable);
                        });
                assertThat(zone.requests(StubZone.TOKEN_PATH)).hasSize(1);
            }
        }
    }
}
