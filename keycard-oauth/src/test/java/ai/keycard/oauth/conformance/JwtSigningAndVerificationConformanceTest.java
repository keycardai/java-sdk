package ai.keycard.oauth.conformance;

import static ai.keycard.oauth.conformance.MlDsaVectors.ML_DSA_44;
import static ai.keycard.oauth.conformance.MlDsaVectors.ML_DSA_65;
import static ai.keycard.oauth.conformance.MlDsaVectors.ML_DSA_87;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

import ai.keycard.oauth.ConfigurationException;
import ai.keycard.oauth.InvalidTokenException;
import ai.keycard.oauth.JwksException;
import ai.keycard.oauth.JwksKeyring;
import ai.keycard.oauth.JwtSigner;
import ai.keycard.oauth.JwtVerifier;
import ai.keycard.oauth.SigningKey;
import ai.keycard.oauth.VerificationKeyring;
import ai.keycard.oauth.testing.StubZone;
import ai.keycard.oauth.testing.TestClock;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.JSONObjectUtils;
import java.net.URI;
import java.security.PublicKey;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** jwt-signing-and-verification.md (spec-version 2), Unit Tests table. */
class JwtSigningAndVerificationConformanceTest {

    private static final URI ISSUER = URI.create("https://acme.keycard.cloud");
    private static RSAKey rsa;
    private static RSAKey other;

    private final TestClock clock = TestClock.start();
    private final AtomicInteger lookups = new AtomicInteger();

    @BeforeAll
    static void keys() throws Exception {
        rsa = new RSAKeyGenerator(2048).keyID("k1").generate();
        other = new RSAKeyGenerator(2048).keyID("k1").generate();
    }

    @Test
    @DisplayName("row 1: claims without iss get the keyring issuer; header has kid and alg RS256")
    void row1() throws Exception {
        String token = signer().sign(Map.of("sub", "user-1"));

        Map<String, Object> header = part(token, 0);
        assertThat(header).containsEntry("alg", "RS256").containsEntry("kid", "k1");
        assertThat(part(token, 1)).containsEntry("iss", ISSUER.toString()).containsEntry("sub", "user-1");
        assertThat(token.split("\\.")).hasSize(3);
    }

    @Test
    @DisplayName("row 2: an iss in the claims is preserved; temporal claims are signed verbatim")
    void row2() throws Exception {
        String token = signer().sign(Map.of("iss", "https://other.example", "exp", 12345, "iat", 12000));

        assertThat(part(token, 1))
                .containsEntry("iss", "https://other.example")
                .containsEntry("exp", 12345L)
                .containsEntry("iat", 12000L)
                .doesNotContainKey("nbf");
    }

    @Test
    @DisplayName("rows 3 and 4: a signed token round-trips through a verifier trusting its issuer")
    void rows3And4() {
        Map<String, Object> claims = verifier().verify(signer().sign(validClaims()));

        assertThat(claims).containsEntry("sub", "user-1").containsEntry("client_id", "app-1");
        assertThat(lookups).hasValue(1);
    }

    @Test
    @DisplayName("row 5: alg none is rejected before any key lookup")
    void row5() {
        String header = Base64URL.encode("{\"alg\":\"none\",\"kid\":\"k1\"}").toString();
        String payload =
                Base64URL.encode(JSONObjectUtils.toJSONString(validClaims())).toString();

        assertThatThrownBy(() -> verifier().verify(header + "." + payload + "."))
                .isInstanceOf(InvalidTokenException.class);
        assertThat(lookups).hasValue(0);
    }

    @Test
    @DisplayName("row 6: an alg outside the allowlist is rejected")
    void row6() throws Exception {
        JwtVerifier es256Only = JwtVerifier.builder(ISSUER)
                .algorithms("ES256")
                .keyring(keyring())
                .clock(clock)
                .build();

        assertThatThrownBy(() -> es256Only.verify(signer().sign(validClaims())))
                .isInstanceOf(InvalidTokenException.class);
        assertThat(lookups).hasValue(0);
    }

    @Test
    @DisplayName("row 7: an untrusted iss is rejected with no key lookup and no network I/O")
    void row7() {
        Map<String, Object> claims = validClaims();
        claims.put("iss", "https://evil.example");

        assertThatThrownBy(() -> verifier().verify(signer().sign(claims))).isInstanceOf(InvalidTokenException.class);
        assertThat(lookups).hasValue(0);
    }

    @Test
    @DisplayName("row 8: a missing exp, or any other required claim, is rejected")
    void row8() {
        for (String claim : List.of("exp", "sub", "aud", "iat", "client_id")) {
            Map<String, Object> claims = validClaims();
            claims.remove(claim);

            assertThatThrownBy(() -> verifier().verify(signer().sign(claims)))
                    .as(claim)
                    .isInstanceOf(InvalidTokenException.class);
        }
    }

    @Test
    @DisplayName("row 9: exp in the past is rejected")
    void row9() {
        Map<String, Object> claims = validClaims();
        claims.put("exp", now() - 1);

        assertThatThrownBy(() -> verifier().verify(signer().sign(claims))).isInstanceOf(InvalidTokenException.class);
    }

    @Test
    @DisplayName("row 10: nbf in the future is rejected")
    void row10() {
        Map<String, Object> claims = validClaims();
        claims.put("nbf", now() + 30);

        assertThatThrownBy(() -> verifier().verify(signer().sign(claims))).isInstanceOf(InvalidTokenException.class);
    }

    @Test
    @DisplayName("rows 11 and 12: with audiences configured, a missing or non-intersecting aud is rejected")
    void rows11And12() {
        JwtVerifier withAudience = JwtVerifier.builder(ISSUER)
                .audiences("https://api.example.com")
                .keyring(keyring())
                .clock(clock)
                .build();
        Map<String, Object> wrong = validClaims();
        wrong.put("aud", List.of("https://other.example.com"));

        assertThatThrownBy(() -> withAudience.verify(signer().sign(wrong))).isInstanceOf(InvalidTokenException.class);

        Map<String, Object> right = validClaims();
        right.put("aud", List.of("https://other.example.com", "https://api.example.com"));
        assertThat(withAudience.verify(signer().sign(right))).containsKey("aud");
    }

    @Test
    @DisplayName("row 13: a missing kid header is rejected")
    void row13() {
        String header = Base64URL.encode("{\"alg\":\"RS256\"}").toString();
        String[] signed = signer().sign(validClaims()).split("\\.");

        assertThatThrownBy(() -> verifier().verify(header + "." + signed[1] + "." + signed[2]))
                .isInstanceOf(InvalidTokenException.class);
        assertThat(lookups).hasValue(0);
    }

    @Test
    @DisplayName("row 14: a tampered signature or payload is rejected")
    void row14() {
        String[] parts = signer().sign(validClaims()).split("\\.");
        Map<String, Object> forged = validClaims();
        forged.put("sub", "admin");
        String swapped = parts[0] + "." + Base64URL.encode(JSONObjectUtils.toJSONString(forged)) + "." + parts[2];

        assertThatThrownBy(() -> verifier().verify(swapped)).isInstanceOf(InvalidTokenException.class);
        String otherKey = JwtSigner.of(signingKey(other)).sign(validClaims());
        assertThatThrownBy(() -> verifier().verify(otherKey)).isInstanceOf(InvalidTokenException.class);
    }

    @Test
    @DisplayName("row 15: an exp just past now is accepted with a wide enough clock skew")
    void row15() {
        Map<String, Object> claims = validClaims();
        claims.put("exp", now() - 20);
        JwtVerifier lenient = JwtVerifier.builder(ISSUER)
                .clockSkew(Duration.ofSeconds(30))
                .keyring(keyring())
                .clock(clock)
                .build();

        assertThat(lenient.verify(signer().sign(claims))).containsKey("exp");
    }

    @Test
    @DisplayName("row 16: one second past exp with the default skew is rejected; the default is zero")
    void row16() {
        Map<String, Object> claims = validClaims();
        claims.put("exp", now() - 1);

        assertThatThrownBy(() -> verifier().verify(signer().sign(claims))).isInstanceOf(InvalidTokenException.class);
        claims.put("exp", now());
        assertThat(verifier().verify(signer().sign(claims))).containsKey("exp");
    }

    @Test
    @DisplayName("errors: malformed tokens are invalid; an unknown kid is invalid; a JWKS outage is not")
    void errorCategories() {
        for (String token : List.of("", "a.b", "a.b.c.d", "!!!.###.$$$")) {
            assertThatThrownBy(() -> verifier().verify(token)).as(token).isInstanceOf(InvalidTokenException.class);
        }
        JwtVerifier missingKey = JwtVerifier.builder(ISSUER)
                .keyring((issuer, kid) -> {
                    throw new JwksException.KeyNotFound("no " + kid);
                })
                .clock(clock)
                .build();
        assertThatThrownBy(() -> missingKey.verify(signer().sign(validClaims())))
                .isInstanceOf(InvalidTokenException.class)
                .hasCauseInstanceOf(JwksException.KeyNotFound.class);

        JwtVerifier outage = JwtVerifier.builder(ISSUER)
                .keyring((issuer, kid) -> {
                    throw new JwksException.Fetch("down", null, true);
                })
                .clock(clock)
                .build();
        assertThatThrownBy(() -> outage.verify(signer().sign(validClaims())))
                .isInstanceOfSatisfying(
                        JwksException.Fetch.class,
                        e -> assertThat(e.retryable()).isTrue());
    }

    @Test
    @DisplayName("row 17a: an allowed ML-DSA-44 vector verifies")
    void row17a() {
        verifyVector(ML_DSA_44);
    }

    @Test
    @DisplayName("row 17b: an allowed ML-DSA-65 vector verifies")
    void row17b() {
        verifyVector(ML_DSA_65);
    }

    @Test
    @DisplayName("row 17c: an allowed ML-DSA-87 vector verifies")
    void row17c() {
        verifyVector(ML_DSA_87);
    }

    private static void verifyVector(String algorithm) {
        MlDsaVectors.assumeSupported(algorithm);
        assertThat(vectorVerifier()
                        .algorithms(algorithm)
                        .keyring(MlDsaVectors.keyring(algorithm))
                        .build()
                        .verify(MlDsaVectors.token(algorithm)))
                .isEqualTo(MlDsaVectors.claims());
    }

    @Test
    @DisplayName("row 18: an ML-DSA signature with a bit flipped is invalid")
    void row18() {
        MlDsaVectors.assumeSupported(ML_DSA_65);
        String[] parts = MlDsaVectors.token(ML_DSA_65).split("\\.");
        byte[] signature = new Base64URL(parts[2]).decode();
        signature[0] ^= 1;
        JwtVerifier verifier = vectorVerifier()
                .algorithms(ML_DSA_65)
                .keyring(MlDsaVectors.keyring(ML_DSA_65))
                .build();

        assertThatThrownBy(() -> verifier.verify(parts[0] + "." + parts[1] + "." + Base64URL.encode(signature)))
                .isInstanceOf(InvalidTokenException.class)
                .hasMessageContaining("signature does not verify");
    }

    @Test
    @DisplayName("row 19: the resolved ML-DSA key must match the token's algorithm")
    void row19() {
        MlDsaVectors.assumeSupported(ML_DSA_44);
        MlDsaVectors.assumeSupported(ML_DSA_65);
        PublicKey wrong =
                MlDsaVectors.keyring(ML_DSA_44).resolve(MlDsaVectors.ISSUER, MlDsaVectors.kid(ML_DSA_44), ML_DSA_44);
        JwtVerifier verifier = vectorVerifier()
                .algorithms(ML_DSA_44, ML_DSA_65)
                .keyring(new VerificationKeyring() {
                    @Override
                    public PublicKey resolve(URI issuer, String kid) {
                        throw new AssertionError("expected the algorithm-aware lookup");
                    }

                    @Override
                    public PublicKey resolve(URI issuer, String kid, String algorithm) {
                        assertThat(issuer).isEqualTo(MlDsaVectors.ISSUER);
                        assertThat(kid).isEqualTo(MlDsaVectors.kid(ML_DSA_65));
                        assertThat(algorithm).isEqualTo(ML_DSA_65);
                        lookups.incrementAndGet();
                        return wrong;
                    }
                })
                .build();

        assertThatThrownBy(() -> verifier.verify(MlDsaVectors.token(ML_DSA_65)))
                .isInstanceOf(InvalidTokenException.class)
                .hasCauseInstanceOf(java.security.InvalidKeyException.class);
        assertThat(lookups).hasValue(1);
    }

    @Test
    @DisplayName("row 20: the default allowlist rejects ML-DSA before resolving a key")
    void row20() {
        JwtVerifier verifier = vectorVerifier().keyring(keyring()).build();
        assertThatThrownBy(() -> verifier.verify(MlDsaVectors.token(ML_DSA_65)))
                .isInstanceOf(InvalidTokenException.class)
                .hasMessageContaining("is not allowed");
        assertThat(lookups).hasValue(0);
    }

    @Test
    @DisplayName("row 21: an allowed ES256 token verifies with a P-256 key")
    void row21() throws Exception {
        ECKey ec = new ECKeyGenerator(Curve.P_256).keyID("k1").generate();
        ECKey p384 = new ECKeyGenerator(Curve.P_384).keyID("k1").generate();
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            String jwks = new JWKSet(List.of(p384.toPublicJWK(), ec.toPublicJWK())).toString();
            zone.respond("GET", StubZone.JWKS_PATH, 200, jwks);
            Map<String, Object> claims = validClaims();
            claims.put("iss", zone.issuer().toString());
            String token = JwtSigner.of(new SigningKey(ec.toECPrivateKey(), "k1", zone.issuer()))
                    .sign(claims);
            JwtVerifier verifier = JwtVerifier.builder(zone.issuer())
                    .clock(clock)
                    .algorithms("ES256")
                    .keyring(JwksKeyring.builder().clock(clock).build())
                    .build();

            assertThat(verifier.verify(token)).containsEntry("sub", "user-1");
        }
    }

    @Test
    @DisplayName("construction: opting into ML-DSA without runtime support is a configuration error")
    void unsupportedMlDsaRuntime() {
        assumeFalse(MlDsaVectors.supported(ML_DSA_65));

        assertThatThrownBy(() -> vectorVerifier().algorithms(ML_DSA_65).build())
                .isInstanceOf(ConfigurationException.class)
                .hasMessageContaining("ML-DSA-65 is not supported by this Java runtime");
    }

    private static JwtVerifier.Builder vectorVerifier() {
        return JwtVerifier.builder(MlDsaVectors.ISSUER)
                .audiences(MlDsaVectors.AUDIENCE)
                .clock(MlDsaVectors.CLOCK);
    }

    @Test
    @DisplayName("construction: no trusted issuer, or an unimplemented algorithm, is a configuration error")
    void construction() {
        assertThatThrownBy(() -> JwtVerifier.builder()).isInstanceOf(ConfigurationException.class);
        assertThatThrownBy(() -> JwtVerifier.builder(ISSUER).algorithms("HS256"))
                .isInstanceOf(ConfigurationException.class);
        assertThatThrownBy(() -> JwtVerifier.builder(ISSUER).algorithms("none"))
                .isInstanceOf(ConfigurationException.class);
    }

    private JwtSigner signer() {
        return JwtSigner.of(signingKey(rsa));
    }

    private static SigningKey signingKey(RSAKey key) {
        try {
            return new SigningKey(key.toRSAPrivateKey(), key.getKeyID(), ISSUER);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private VerificationKeyring keyring() {
        return (issuer, kid) -> {
            lookups.incrementAndGet();
            try {
                return rsa.toRSAPublicKey();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        };
    }

    private JwtVerifier verifier() {
        return JwtVerifier.builder(ISSUER).keyring(keyring()).clock(clock).build();
    }

    private Map<String, Object> validClaims() {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", ISSUER.toString());
        claims.put("sub", "user-1");
        claims.put("aud", "https://api.example.com");
        claims.put("client_id", "app-1");
        claims.put("iat", now() - 10);
        claims.put("exp", now() + 300);
        return claims;
    }

    private long now() {
        return clock.instant().getEpochSecond();
    }

    private static Map<String, Object> part(String token, int index) throws Exception {
        return JSONObjectUtils.parse(new Base64URL(token.split("\\.")[index]).decodeToString());
    }
}
