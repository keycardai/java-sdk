package ai.keycard.mcp;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import ai.keycard.oauth.ConfigurationException;
import ai.keycard.oauth.JwtSigner;
import ai.keycard.oauth.SigningKey;
import ai.keycard.oauth.TokenVerifier;
import ai.keycard.oauth.testing.BasicAuth;
import ai.keycard.oauth.testing.MlDsaVectors;
import ai.keycard.oauth.testing.StubZone;
import com.nimbusds.jose.util.JSONObjectUtils;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.http.HttpResponse;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class BearerTokenVerificationMiddlewareConformanceTest {

    @Test
    @DisplayName("a provider accepts ML-DSA-65 only with an explicit allowlist")
    void aProviderAcceptsMLDSAOnlyWithAnExplicitAllowlist() {
        String algorithm = MlDsaVectors.ML_DSA_65;
        String bearer = "Bearer " + MlDsaVectors.token(algorithm);
        for (boolean optIn : List.of(false, true)) {
            var provider = AuthProvider.builder(MlDsaVectors.ISSUER)
                    .resourceIdentifier(MlDsaVectors.AUDIENCE)
                    .clock(MlDsaVectors.CLOCK)
                    .transport(MlDsaVectors.transport(algorithm));
            if (optIn) {
                provider.algorithms(algorithm);
            }
            try (TestServer server = new TestServer()
                    .filter(
                            "/mcp",
                            RequireBearerAuthFilter.builder(provider.build()).build())
                    .servlet("/mcp", new TestServer.Echo())
                    .start()) {
                var response = server.get("/mcp", "Authorization", bearer);
                if (optIn) {
                    assertThat(response.statusCode()).isEqualTo(200);
                    assertThat(response.body()).startsWith("subject|");
                } else {
                    assertThat(response.statusCode()).isEqualTo(401);
                    assertThat(response.headers().firstValue("WWW-Authenticate").orElseThrow())
                            .contains("error=\"invalid_token\"");
                }
            }
        }
    }

    @Test
    @DisplayName("no Authorization header is 401 with a resource_metadata challenge")
    void noAuthorizationHeaderIsWithAResourceMetadataChallenge() {
        try (StubZone zone = TestServer.zone();
                TestServer server = protect(zone, new String[0])) {
            HttpResponse<String> response = server.get("/mcp");

            assertThat(response.statusCode()).isEqualTo(401);
            assertThat(response.headers().firstValue("WWW-Authenticate"))
                    .hasValue(
                            "Bearer resource_metadata=\"" + server.url("/.well-known/oauth-protected-resource") + "\"");
        }
    }

    @Test
    @DisplayName("a header that is not two parts is 400")
    void aHeaderThatIsNotTwoPartsIs() {
        try (StubZone zone = TestServer.zone();
                TestServer server = protect(zone, new String[0])) {
            for (String header : List.of("Bearer", "Bearer a b", "garbage")) {
                assertThat(server.get("/mcp", "Authorization", header).statusCode())
                        .as(header)
                        .isEqualTo(400);
            }
        }
    }

    @Test
    @DisplayName("a non-bearer scheme is 401 invalid_token")
    void aNonBearerSchemeIsInvalidToken() {
        try (StubZone zone = TestServer.zone();
                TestServer server = protect(zone, new String[0])) {
            HttpResponse<String> response = server.get("/mcp", "Authorization", BasicAuth.header("user", "pass"));

            assertThat(response.statusCode()).isEqualTo(401);
            assertThat(response.headers().firstValue("WWW-Authenticate").orElseThrow())
                    .contains("error=\"invalid_token\"")
                    .contains("resource_metadata=");
        }
    }

    @Test
    @DisplayName("a valid token proceeds with the auth context populated")
    void aValidTokenProceedsWithTheAuthContextPopulated() {
        try (StubZone zone = TestServer.zone();
                TestServer server = protect(zone, new String[0])) {
            HttpResponse<String> response =
                    server.get("/mcp", "Authorization", "bearer " + TestServer.token(zone, "read write"));

            assertThat(response.statusCode()).isEqualTo(200);
            String[] fields = response.body().split("\\|");
            assertThat(fields[0]).isEqualTo("user-1");
            assertThat(fields[1]).isEqualTo("user");
            assertThat(fields[2]).isEqualTo("client-1");
            assertThat(fields[3]).isEqualTo("app-1");
            assertThat(fields[4]).isEqualTo("read write");
            assertThat(fields[5]).isEqualTo(TestServer.AUDIENCE);
            assertThat(Long.parseLong(fields[6])).isPositive();
        }
    }

    @Test
    @DisplayName("the caller exposes both audiences and the complete actor chain")
    void theCallerExposesBothAudiencesAndTheCompleteActorChain() throws Exception {
        List<String> audiences = List.of("resource-a", "resource-b");
        Map<String, Object> actor = Map.of("sub", "actor", "act", Map.of("sub", "previous"));

        assertThat(callerClaims(audiences, Map.of("act", actor)))
                .containsEntry("aud", audiences)
                .containsEntry("act", actor);
    }

    @Test
    @DisplayName("the caller exposes a scalar audience as a one-element list")
    void theCallerExposesAScalarAudienceAsAOneElementList() throws Exception {
        assertThat(callerClaims("resource-a", Map.of())).containsEntry("aud", List.of("resource-a"));
    }

    @Test
    @DisplayName("an invalid, expired or wrong-issuer token is 401 invalid_token")
    void anInvalidExpiredOrWrongIssuerTokenIsInvalidToken() {
        try (StubZone zone = TestServer.zone();
                StubZone other = TestServer.zone();
                TestServer server = protect(zone, new String[0])) {
            for (String token : List.of("not.a.jwt", TestServer.token(other, "read"))) {
                HttpResponse<String> response = server.get("/mcp", "Authorization", "Bearer " + token);

                assertThat(response.statusCode()).isEqualTo(401);
                assertThat(response.headers().firstValue("WWW-Authenticate").orElseThrow())
                        .contains("error=\"invalid_token\"");
            }
        }
    }

    @Test
    @DisplayName("a valid token missing a required scope is 403 insufficient_scope")
    void aValidTokenMissingARequiredScopeIsInsufficientScope() {
        try (StubZone zone = TestServer.zone();
                TestServer server = protect(zone, new String[] {"write"})) {
            HttpResponse<String> response =
                    server.get("/mcp", "Authorization", "Bearer " + TestServer.token(zone, "read"));

            assertThat(response.statusCode()).isEqualTo(403);
            assertThat(response.headers().firstValue("WWW-Authenticate").orElseThrow())
                    .contains("error=\"insufficient_scope\"");
        }
    }

    @Test
    @DisplayName(
            "no audience warns once and accepts any resource; an audience doesn't warn and rejects others")
    void noAudienceWarnsOnceAndAcceptsAnyResourceAnAudienceDoesnTWarnAndRejectsOthers() {
        List<LogRecord> warnings = new ArrayList<>();
        Logger logger = Logger.getLogger(TokenVerifier.class.getName());
        Handler capture = new Handler() {
            @Override
            public void publish(LogRecord record) {
                if (record.getLevel().intValue() >= Level.WARNING.intValue()) {
                    warnings.add(record);
                }
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        logger.addHandler(capture);
        try (StubZone zone = TestServer.zone()) {
            TokenVerifier open = TokenVerifier.builder(zone.issuer()).build();
            assertThat(warnings).hasSize(1);
            assertThat(warnings.get(0).getMessage()).contains("audiences(");

            String otherResource = TestServer.token(zone, "read", "https://other.example", TestServer.KEY.getKeyID());
            try (TestServer server = new TestServer()
                    .filter("/mcp", RequireBearerAuthFilter.builder(open).build())
                    .servlet("/mcp", new TestServer.Echo())
                    .start()) {
                assertThat(server.get("/mcp", "Authorization", "Bearer " + otherResource)
                                .statusCode())
                        .isEqualTo(200);
            }
            assertThat(warnings).hasSize(1);

            TokenVerifier pinned = TokenVerifier.builder(zone.issuer())
                    .audiences(TestServer.AUDIENCE)
                    .build();
            assertThat(warnings).hasSize(1);
            try (TestServer server = new TestServer()
                    .filter("/mcp", RequireBearerAuthFilter.builder(pinned).build())
                    .servlet("/mcp", new TestServer.Echo())
                    .start()) {
                HttpResponse<String> response = server.get("/mcp", "Authorization", "Bearer " + otherResource);
                assertThat(response.statusCode()).isEqualTo(401);
                assertThat(response.headers().firstValue("WWW-Authenticate").orElseThrow())
                        .contains("error=\"invalid_token\"");
            }
        } finally {
            logger.removeHandler(capture);
        }
    }

    @Test
    @DisplayName("a scalar audience matches the second configured audience")
    void aScalarAudienceMatchesTheSecondConfiguredAudience() {
        assertAudienceResponse("resource-b", 200);
    }

    @Test
    @DisplayName("a scalar audience with no match is 401 invalid_token")
    void aScalarAudienceWithNoMatchIsInvalidToken() {
        assertAudienceResponse("resource-c", 401);
    }

    @Test
    @DisplayName("an array audience with one match proceeds")
    void anArrayAudienceWithOneMatchProceeds() {
        assertAudienceResponse(List.of("resource-c", "resource-b"), 200);
    }

    @Test
    @DisplayName("an array audience with no match is 401 invalid_token")
    void anArrayAudienceWithNoMatchIsInvalidToken() {
        assertAudienceResponse(List.of("resource-c", "resource-d"), 401);
    }

    @Test
    @DisplayName("explicitly empty audiences are a configuration error")
    void explicitlyEmptyAudiencesAreAConfigurationError() {
        try (StubZone zone = TestServer.zone()) {
            assertThatThrownBy(() ->
                            TokenVerifier.builder(zone.issuer()).audiences().build())
                    .isInstanceOf(ConfigurationException.class)
                    .hasMessageContaining("audiences");
        }
    }

    @Test
    @DisplayName("the auth provider rejects explicitly empty audiences")
    void theAuthProviderRejectsExplicitlyEmptyAudiences() {
        try (StubZone zone = TestServer.zone()) {
            assertThatThrownBy(() -> AuthProvider.builder(zone.issuer()).audiences())
                    .isInstanceOf(ConfigurationException.class)
                    .hasMessageContaining("audiences");
        }
    }

    private void assertAudienceResponse(Object audience, int status) {
        try (StubZone zone = TestServer.zone();
                TestServer server = new TestServer()
                        .filter(
                                "/mcp",
                                RequireBearerAuthFilter.builder(TokenVerifier.builder(zone.issuer())
                                                .audiences("resource-a", "resource-b")
                                                .build())
                                        .build())
                        .servlet("/mcp", new TestServer.Echo())
                        .start()) {
            String token = TestServer.tokenWithAudienceClaim(zone, "read", audience, TestServer.KEY.getKeyID());
            HttpResponse<String> response = server.get("/mcp", "Authorization", "Bearer " + token);
            assertThat(response.statusCode()).isEqualTo(status);
            if (status == 401) {
                assertThat(response.headers().firstValue("WWW-Authenticate").orElseThrow())
                        .contains("error=\"invalid_token\"");
            }
        }
    }

    @Test
    @DisplayName("a JWKS fetch failure is 503 temporarily_unavailable with no challenge")
    void aJWKSFetchFailureIsTemporarilyUnavailableWithNoChallenge() {
        try (StubZone zone = StubZone.start().serveDiscovery();
                TestServer server = protect(zone, new String[0])) {
            zone.respond("GET", StubZone.JWKS_PATH, 500, "{}");

            HttpResponse<String> response =
                    server.get("/mcp", "Authorization", "Bearer " + TestServer.token(zone, "read"));

            assertThat(response.statusCode()).isEqualTo(503);
            assertThat(response.body()).isEqualTo("{\"error\":\"temporarily_unavailable\"}");
            assertThat(response.headers().firstValue("WWW-Authenticate")).isEmpty();
        }
    }

    @Test
    @DisplayName("a discovery failure is 503 temporarily_unavailable with no challenge")
    void aDiscoveryFailureIsTemporarilyUnavailableWithNoChallenge() {
        try (StubZone zone = StubZone.start();
                TestServer server = protect(zone, new String[0])) {
            zone.respond("GET", StubZone.DISCOVERY_PATH, 503, "{}");

            HttpResponse<String> response =
                    server.get("/mcp", "Authorization", "Bearer " + TestServer.token(zone, "read"));

            assertThat(response.statusCode()).isEqualTo(503);
            assertThat(response.headers().firstValue("WWW-Authenticate")).isEmpty();
        }
    }

    @Test
    @DisplayName("a kid absent from a JWKS that loaded is 401 invalid_token")
    void aKidAbsentFromAJWKSThatLoadedIsInvalidToken() {
        try (StubZone zone = TestServer.zone();
                TestServer server = protect(zone, new String[0])) {
            String unknownKid = TestServer.token(zone, "read", TestServer.AUDIENCE, "rotated-away");

            HttpResponse<String> response = server.get("/mcp", "Authorization", "Bearer " + unknownKid);

            assertThat(response.statusCode()).isEqualTo(401);
            assertThat(response.headers().firstValue("WWW-Authenticate").orElseThrow())
                    .contains("error=\"invalid_token\"");
        }
    }

    @Test
    @DisplayName("multi-zone: a request whose zone can't be resolved is rejected")
    void unresolvedZone() {
        try (StubZone zone = TestServer.zone();
                TestServer server = new TestServer()
                        .filter(
                                "/mcp",
                                RequireBearerAuthFilter.builder(verifier(zone))
                                        .zoneResolver(request -> null)
                                        .build())
                        .servlet("/mcp", new TestServer.Echo())
                        .start()) {
            HttpResponse<String> response =
                    server.get("/mcp", "Authorization", "Bearer " + TestServer.token(zone, "read"));

            assertThat(response.statusCode()).isEqualTo(401);
        }
    }

    @Test
    @DisplayName("the challenge URL follows X-Forwarded-Proto and Host")
    void forwardedOrigin() {
        try (StubZone zone = TestServer.zone();
                TestServer server = protect(zone, new String[0])) {
            HttpResponse<String> response = server.get("/mcp", "X-Forwarded-Proto", "https");

            assertThat(response.headers().firstValue("WWW-Authenticate").orElseThrow())
                    .contains("resource_metadata=\"https://127.0.0.1:");
        }
    }

    private static Map<String, Object> callerClaims(Object audience, Map<String, Object> additionalClaims)
            throws Exception {
        try (StubZone zone = TestServer.zone();
                TestServer server = new TestServer()
                        .filter(
                                "/mcp",
                                RequireBearerAuthFilter.builder(TokenVerifier.builder(zone.issuer())
                                                .audiences("resource-a")
                                                .build())
                                        .build())
                        .servlet("/mcp", new HttpServlet() {
                            private static final long serialVersionUID = 1L;

                            @Override
                            protected void doGet(HttpServletRequest request, HttpServletResponse response)
                                    throws IOException {
                                response.getWriter()
                                        .write(JSONObjectUtils.toJSONString(KeycardRequest.accessToken(request)
                                                .orElseThrow()
                                                .claims()));
                            }
                        })
                        .start()) {
            long now = Instant.now().getEpochSecond();
            Map<String, Object> claims = new LinkedHashMap<>(additionalClaims);
            claims.put("iss", zone.issuer().toString());
            claims.put("sub", "user-1");
            claims.put("client_id", "client-1");
            claims.put("aud", audience);
            claims.put("iat", now);
            claims.put("exp", now + 300);
            String token = JwtSigner.of(
                            new SigningKey(TestServer.KEY.toRSAPrivateKey(), TestServer.KEY.getKeyID(), null))
                    .sign(claims);

            HttpResponse<String> response = server.get("/mcp", "Authorization", "Bearer " + token);

            assertThat(response.statusCode()).isEqualTo(200);
            return JSONObjectUtils.parse(response.body());
        }
    }

    private static TokenVerifier verifier(StubZone zone) {
        return TokenVerifier.builder(zone.issuer())
                .audiences(TestServer.AUDIENCE)
                .build();
    }

    private static TestServer protect(StubZone zone, String[] scopes) {
        return new TestServer()
                .filter(
                        "/mcp",
                        RequireBearerAuthFilter.builder(verifier(zone))
                                .requiredScopes(scopes)
                                .build())
                .servlet("/mcp", new TestServer.Echo())
                .start();
    }
}
