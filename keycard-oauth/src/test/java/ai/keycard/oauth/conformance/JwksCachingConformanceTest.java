package ai.keycard.oauth.conformance;

import static ai.keycard.oauth.testing.MlDsaVectors.ML_DSA_44;
import static ai.keycard.oauth.testing.MlDsaVectors.ML_DSA_65;
import static ai.keycard.oauth.testing.MlDsaVectors.ML_DSA_87;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import ai.keycard.oauth.InvalidTokenException;
import ai.keycard.oauth.JwksException;
import ai.keycard.oauth.JwksKeyring;
import ai.keycard.oauth.JwtSigner;
import ai.keycard.oauth.JwtVerifier;
import ai.keycard.oauth.KeycardHttpTransport;
import ai.keycard.oauth.NetworkException;
import ai.keycard.oauth.SigningKey;
import ai.keycard.oauth.TransportResponse;
import ai.keycard.oauth.testing.MlDsaVectors;
import ai.keycard.oauth.testing.StubZone;
import ai.keycard.oauth.testing.TestClock;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.JSONObjectUtils;
import java.net.ConnectException;
import java.net.URI;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class JwksCachingConformanceTest {

    private static RSAKey k1;
    private static RSAKey k2;
    private static RSAKey k9;

    private final TestClock clock = TestClock.start();

    @BeforeAll
    static void keys() throws Exception {
        k1 = new RSAKeyGenerator(2048).keyID("k1").generate();
        k2 = new RSAKeyGenerator(2048).keyID("k2").generate();
        k9 = new RSAKeyGenerator(2048).keyID("k9").generate();
    }

    @Test
    @DisplayName("a keyring prints only its issuer identifiers")
    void keyringPrintsOnlyIssuerIdentifiers() {
        try (StubZone zone = zone(k1)) {
            JwksKeyring keyring = keyring(zone);
            keyring.resolve(zone.issuer(), "k1");
            assertThat(keyring.toString()).isEqualTo("JwksKeyring[issuers=[" + zone.issuer() + "]]");
        }
    }

    @Test
    @DisplayName("a cold lookup discovers jwks_uri, fetches the JWKS and returns the matching key")
    void aColdLookupDiscoversJwksUriFetchesTheJWKSAndReturnsTheMatchingKey() throws Exception {
        try (StubZone zone = zone(k1, k2)) {
            PublicKey key = keyring(zone).resolve(zone.issuer(), "k1");

            assertThat(key).isEqualTo(k1.toRSAPublicKey());
            assertThat(zone.requests(StubZone.DISCOVERY_PATH)).hasSize(1);
            assertThat(zone.requests(StubZone.JWKS_PATH)).hasSize(1);
        }
    }

    @Test
    @DisplayName("a second lookup of the same issuer, kid and alg within key_ttl is served from cache")
    void aSecondLookupOfTheSameIssuerKidAndAlgWithinKeyTtlIsServedFromCache() {
        try (StubZone zone = zone(k1)) {
            JwksKeyring keyring = keyring(zone);
            PublicKey first = keyring.resolve(zone.issuer(), "k1", "RS256");
            clock.advance(Duration.ofMinutes(4));
            assertThat(keyring.resolve(zone.issuer(), "k1", "RS256")).isSameAs(first);

            assertThat(zone.requests()).hasSize(2);
        }
    }

    @Test
    @DisplayName("a rediscovered JWKS endpoint replaces cached keys from the previous endpoint")
    void rediscoveredJwksEndpointReplacesCachedKeys() throws Exception {
        URI issuer = FakeZone.ISSUER;
        var jwksPath = new AtomicReference<>("/old-jwks");
        String oldJwks = jwks(k1);
        RSAKey replacement = new RSAKey.Builder(k2.toRSAPublicKey()).keyID("k1").build();
        String newJwks = jwks(replacement, k9);
        KeycardHttpTransport transport = request -> {
            String path = request.uri().getPath();
            if (path.startsWith("/.well-known")) {
                return FakeZone.json(
                        "{\"issuer\":\"" + issuer + "\",\"jwks_uri\":\"" + issuer + jwksPath.get() + "\"}");
            }
            return FakeZone.json(
                    switch (path) {
                        case "/old-jwks" -> oldJwks;
                        case "/new-jwks" -> newJwks;
                        default -> throw new AssertionError("unexpected request: " + path);
                    });
        };
        JwksKeyring keyring = JwksKeyring.builder()
                .transport(transport)
                .clock(clock)
                .discoveryTtl(Duration.ofMinutes(1))
                .keyTtl(Duration.ofMinutes(5))
                .build();

        PublicKey original = keyring.resolve(issuer, "k1", "RS256");
        assertThat(original).isEqualTo(k1.toRSAPublicKey());
        jwksPath.set("/new-jwks");
        clock.advance(Duration.ofMinutes(2));

        assertThat(keyring.resolve(issuer, "k1", "RS256")).isSameAs(original);
        assertThat(keyring.resolve(issuer, "k9", "RS256")).isEqualTo(k9.toRSAPublicKey());
        assertThat(keyring.resolve(issuer, "k1", "RS256")).isEqualTo(replacement.toRSAPublicKey());
    }

    @Test
    @DisplayName("a lookup after key_ttl fetches the JWKS again")
    void aLookupAfterKeyTtlFetchesTheJWKSAgain() {
        try (StubZone zone = zone(k1)) {
            JwksKeyring keyring = keyring(zone);
            keyring.resolve(zone.issuer(), "k1");
            clock.advance(Duration.ofMinutes(5));
            keyring.resolve(zone.issuer(), "k1");

            assertThat(zone.requests(StubZone.JWKS_PATH)).hasSize(2);
            assertThat(zone.requests(StubZone.DISCOVERY_PATH)).hasSize(1);
        }
    }

    @Test
    @DisplayName("another kid in the cached set reuses jwks_uri and needs no network")
    void anotherKidInTheCachedSetReusesJwksUriAndNeedsNoNetwork() throws Exception {
        try (StubZone zone = zone(k1, k2)) {
            JwksKeyring keyring = keyring(zone);
            keyring.resolve(zone.issuer(), "k1");

            assertThat(keyring.resolve(zone.issuer(), "k2")).isEqualTo(k2.toRSAPublicKey());
            assertThat(zone.requests()).hasSize(2);
        }
    }

    @Test
    @DisplayName("a kid absent from the fetched JWKS is a key-not-found error")
    void aKidAbsentFromTheFetchedJWKSIsAKeyNotFoundError() {
        try (StubZone zone = zone(k1)) {
            assertThatThrownBy(() -> keyring(zone).resolve(zone.issuer(), "k7"))
                    .isInstanceOfSatisfying(
                            JwksException.KeyNotFound.class,
                            e -> assertThat(e.retryable()).isFalse());
        }
    }

    @Test
    @DisplayName("discovery without jwks_uri is a discovery error")
    void discoveryWithoutJwksUriIsADiscoveryError() {
        try (StubZone zone = StubZone.start()) {
            zone.respond("GET", StubZone.DISCOVERY_PATH, 200, "{\"issuer\":\"" + zone.issuer() + "\"}");

            assertThatThrownBy(() -> keyring(zone).resolve(zone.issuer(), "k1"))
                    .isInstanceOf(JwksException.Discovery.class);
        }
    }

    @Test
    @DisplayName("a non-2xx JWKS response is a fetch error")
    void aNonXxJWKSResponseIsAFetchError() {
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            zone.respond("GET", StubZone.JWKS_PATH, 503, "{}");
            assertThatThrownBy(() -> keyring(zone).resolve(zone.issuer(), "k1"))
                    .isInstanceOfSatisfying(
                            JwksException.Fetch.class,
                            e -> assertThat(e.retryable()).isTrue());

            zone.respond("GET", StubZone.JWKS_PATH, 404, "{}");
            assertThatThrownBy(() -> keyring(zone).resolve(zone.issuer(), "k1"))
                    .isInstanceOfSatisfying(
                            JwksException.Fetch.class,
                            e -> assertThat(e.retryable()).isFalse());

            zone.respond("GET", StubZone.JWKS_PATH, 200, "not a key set");
            assertThatThrownBy(() -> keyring(zone).resolve(zone.issuer(), "k1"))
                    .isInstanceOf(JwksException.Fetch.class);
        }
    }

    @Test
    @DisplayName("a cross-origin jwks_uri is rejected before any key fetch")
    void aCrossOriginJwksUriIsRejectedBeforeAnyKeyFetch() {
        try (StubZone zone = StubZone.start()) {
            zone.respond(
                    "GET",
                    StubZone.DISCOVERY_PATH,
                    200,
                    "{\"issuer\":\"" + zone.issuer() + "\",\"jwks_uri\":\"https://evil.example/jwks.json\"}");

            assertThatThrownBy(() -> keyring(zone).resolve(zone.issuer(), "k1"))
                    .isInstanceOf(JwksException.UriValidation.class);
            assertThat(zone.requests()).hasSize(1);
        }
    }

    @Test
    @DisplayName("concurrent cold lookups, same or different kids, share one JWKS fetch")
    void concurrentColdLookupsSameOrDifferentKidsShareOneJWKSFetch() throws Exception {
        FakeZone fake = new FakeZone(k1, k2);
        CountDownLatch release = new CountDownLatch(1);
        fake.jwksGate = release;
        JwksKeyring keyring = fake.keyring(clock);

        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            List<Future<PublicKey>> lookups = new ArrayList<>();
            for (int i = 0; i < 8; i++) {
                String kid = i % 2 == 0 ? "k1" : "k2";
                lookups.add(pool.submit(() -> keyring.resolve(FakeZone.ISSUER, kid, "RS256")));
            }
            Thread.sleep(200);
            release.countDown();
            for (Future<PublicKey> lookup : lookups) {
                assertThat(lookup.get(5, TimeUnit.SECONDS)).isNotNull();
            }
            assertThat(fake.jwksFetches).hasValue(1);
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    @DisplayName("a JWKS network failure paces the next key-set fetch")
    void aJWKSNetworkFailurePacesTheNextKeySetFetch() {
        FakeZone fake = new FakeZone(k1);
        fake.failJwksTimes.set(1);
        JwksKeyring keyring = fake.keyring(clock);

        assertThatThrownBy(() -> keyring.resolve(FakeZone.ISSUER, "k1"))
                .isInstanceOfSatisfying(
                        JwksException.Fetch.class,
                        e -> assertThat(e.retryable()).isTrue());
        assertThatThrownBy(() -> keyring.resolve(FakeZone.ISSUER, "k1")).isInstanceOf(JwksException.Fetch.class);
        assertThat(fake.jwksFetches).hasValue(1);
        clock.advance(Duration.ofMillis(1200));
        assertThat(keyring.resolve(FakeZone.ISSUER, "k1")).isNotNull();
        assertThat(fake.jwksFetches).hasValue(2);
    }

    @Test
    @DisplayName("a transient discovery failure paces the next discovery fetch")
    void aTransientDiscoveryFailurePacesTheNextDiscoveryFetch() {
        FakeZone fake = new FakeZone(k1);
        fake.failDiscoveryTimes.set(1);
        JwksKeyring keyring = fake.keyring(clock);

        assertThatThrownBy(() -> keyring.resolve(FakeZone.ISSUER, "k1"))
                .isInstanceOfSatisfying(
                        JwksException.Discovery.class,
                        e -> assertThat(e.retryable()).isTrue());
        assertThatThrownBy(() -> keyring.resolve(FakeZone.ISSUER, "k1")).isInstanceOf(JwksException.Discovery.class);
        assertThat(fake.discoveries).hasValue(1);
        clock.advance(Duration.ofMillis(1200));
        assertThat(keyring.resolve(FakeZone.ISSUER, "k1")).isNotNull();
        assertThat(fake.discoveries).hasValue(2);
    }

    @Test
    @DisplayName("a JWKS Retry-After delay is capped at 60 seconds and shared across kids")
    void aJWKSRetryAfterDelayIsCappedAtSecondsAndSharedAcrossKids() {
        FakeZone fake = new FakeZone(k1, k2);
        fake.throttleFirstJwks = true;
        JwksKeyring keyring = fake.keyring(clock);
        assertThatThrownBy(() -> keyring.resolve(FakeZone.ISSUER, "k1"))
                .isInstanceOfSatisfying(
                        JwksException.Fetch.class,
                        e -> assertThat(e.retryable()).isTrue());
        clock.advance(Duration.ofMillis(59999));
        assertThatThrownBy(() -> keyring.resolve(FakeZone.ISSUER, "k2")).isInstanceOf(JwksException.Fetch.class);
        assertThat(fake.jwksFetches).hasValue(1);
        clock.advance(Duration.ofMillis(1));
        assertThat(keyring.resolve(FakeZone.ISSUER, "k2")).isNotNull();
        assertThat(fake.jwksFetches).hasValue(2);
    }

    @Test
    @DisplayName("a lookup cancelled mid-fetch doesn't stop a second lookup from succeeding")
    void aLookupCancelledMidFetchDoesnTStopASecondLookupFromSucceeding() throws Exception {
        FakeZone fake = new FakeZone(k1);
        fake.blockFirstJwks = true;
        JwksKeyring keyring = fake.keyring(clock);

        AtomicReference<Throwable> cancelled = new AtomicReference<>();
        Thread first = new Thread(() -> {
            try {
                keyring.resolve(FakeZone.ISSUER, "k1");
            } catch (RuntimeException e) {
                cancelled.set(e);
            }
        });
        first.start();
        assertThat(fake.firstJwksEntered.await(5, TimeUnit.SECONDS)).isTrue();

        ExecutorService pool = Executors.newSingleThreadExecutor();
        try {
            Future<PublicKey> second = pool.submit(() -> keyring.resolve(FakeZone.ISSUER, "k1"));
            Thread.sleep(200);
            first.interrupt();
            first.join(5000);

            assertThat(cancelled.get())
                    .isInstanceOf(JwksException.Fetch.class)
                    .cause()
                    .isInstanceOf(NetworkException.class);
            assertThat(second.get(5, TimeUnit.SECONDS)).isNotNull();
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    @DisplayName("unknown kids within the cooldown cost no fetch beyond the one that filled the set")
    void unknownKidsWithinTheCooldownCostNoFetchBeyondTheOneThatFilledTheSet() {
        try (StubZone zone = zone(k1)) {
            JwksKeyring keyring = keyring(zone);
            keyring.resolve(zone.issuer(), "k1");

            for (int i = 0; i < 20; i++) {
                String forged = "forged-" + i;
                assertThatThrownBy(() -> keyring.resolve(zone.issuer(), forged))
                        .isInstanceOf(JwksException.KeyNotFound.class);
                clock.advance(Duration.ofSeconds(1));
            }
            assertThat(zone.requests(StubZone.JWKS_PATH)).hasSize(1);
        }
    }

    @Test
    @DisplayName("a kid that rotates in is found after the cooldown with one more fetch")
    void aKidThatRotatesInIsFoundAfterTheCooldownWithOneMoreFetch() throws Exception {
        try (StubZone zone = zone(k1)) {
            JwksKeyring keyring = keyring(zone);
            keyring.resolve(zone.issuer(), "k1");
            serveJwks(zone, k1, k9);

            assertThatThrownBy(() -> keyring.resolve(zone.issuer(), "k9"))
                    .isInstanceOf(JwksException.KeyNotFound.class);
            clock.advance(Duration.ofSeconds(30));
            assertThat(keyring.resolve(zone.issuer(), "k9")).isEqualTo(k9.toRSAPublicKey());
            assertThat(zone.requests(StubZone.JWKS_PATH)).hasSize(2);
        }
    }

    @Test
    @DisplayName("after invalidate or clear, a lookup the old set lacked fetches regardless of the cooldown")
    void afterInvalidateOrClearALookupTheOldSetLackedFetchesRegardlessOfTheCooldown() {
        try (StubZone zone = zone(k1)) {
            JwksKeyring keyring = keyring(zone);
            keyring.resolve(zone.issuer(), "k1");
            serveJwks(zone, k1, k9);

            keyring.invalidate(zone.issuer());
            assertThat(keyring.resolve(zone.issuer(), "k9")).isNotNull();
            assertThat(zone.requests(StubZone.JWKS_PATH)).hasSize(2);

            serveJwks(zone, k1, k9, k2);
            keyring.clear();
            assertThat(keyring.resolve(zone.issuer(), "k2")).isNotNull();
            assertThat(zone.requests(StubZone.JWKS_PATH)).hasSize(3);
        }
    }

    @Test
    @DisplayName("invalidating an issuer drops cached keys from its previous JWKS endpoint")
    void invalidateDropsKeysFromPreviousEndpoint() throws Exception {
        try (StubZone zone = zone(k1)) {
            URI issuer = zone.issuer();
            String alternatePath = "/alternate-jwks";
            zone.respond("GET", alternatePath, 200, jwks(k2));
            JwksKeyring keyring = JwksKeyring.builder()
                    .clock(clock)
                    .discoveryTtl(Duration.ofMinutes(1))
                    .build();

            assertThat(keyring.resolve(issuer, "k1", "RS256")).isEqualTo(k1.toRSAPublicKey());
            zone.respond(
                    "GET",
                    StubZone.DISCOVERY_PATH,
                    200,
                    "{\"issuer\":\"" + issuer + "\",\"jwks_uri\":\"" + issuer + alternatePath + "\"}");
            clock.advance(Duration.ofMinutes(2));
            assertThat(keyring.resolve(issuer, "k2", "RS256")).isEqualTo(k2.toRSAPublicKey());

            keyring.invalidate(URI.create(issuer + "/"));
            RSAKey replacement =
                    new RSAKey.Builder(k2.toRSAPublicKey()).keyID("k1").build();
            zone.serveDiscovery();
            serveJwks(zone, replacement, k9);
            assertThat(keyring.resolve(issuer, "k9", "RS256")).isEqualTo(k9.toRSAPublicKey());
            assertThat(keyring.resolve(issuer, "k1", "RS256")).isEqualTo(replacement.toRSAPublicKey());
        }
    }

    @Test
    @DisplayName("a cooldown of 0 fetches on every unknown-kid lookup")
    void aCooldownOfFetchesOnEveryUnknownKidLookup() {
        try (StubZone zone = zone(k1)) {
            JwksKeyring keyring = JwksKeyring.builder()
                    .clock(clock)
                    .jwksRefetchCooldown(Duration.ZERO)
                    .build();
            keyring.resolve(zone.issuer(), "k1");
            for (int i = 0; i < 3; i++) {
                assertThatThrownBy(() -> keyring.resolve(zone.issuer(), "unknown"))
                        .isInstanceOf(JwksException.KeyNotFound.class);
            }

            assertThat(zone.requests(StubZone.JWKS_PATH)).hasSize(4);
        }
    }

    @Test
    @DisplayName("a JWKS holding an RSA key and an ML-DSA (AKP) key fetches, and k1 resolves to the RSA key")
    void aJWKSHoldingAnRSAKeyAndAnMLDSAAKPKeyFetchesAndK1ResolvesToTheRSAKey() throws Exception {
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            zone.respond("GET", StubZone.JWKS_PATH, 200, jwksWith(k1, List.of(akpEntry("k2"))));

            assertThat(keyring(zone).resolve(zone.issuer(), "k1", "RS256")).isEqualTo(k1.toRSAPublicKey());
        }
    }

    @Test
    @DisplayName("a kid naming only the ML-DSA (AKP) key is key-not-found, and a token naming it is invalid")
    void aKidNamingOnlyTheMLDSAAKPKeyIsKeyNotFoundAndATokenNamingItIsInvalid() throws Exception {
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            zone.respond("GET", StubZone.JWKS_PATH, 200, jwksWith(k1, List.of(akpEntry("k2"))));
            JwksKeyring keyring = keyring(zone);

            assertThatThrownBy(() -> keyring.resolve(zone.issuer(), "k2", "RS256"))
                    .isInstanceOfSatisfying(
                            JwksException.KeyNotFound.class,
                            e -> assertThat(e.retryable()).isFalse());

            // Signed with an RSA key whose header names k2, so the keyring, not the signature,
            // decides the outcome.
            String token = JwtSigner.of(new SigningKey(k2.toRSAPrivateKey(), "k2", zone.issuer()))
                    .sign(tokenClaims(zone.issuer()));
            JwtVerifier verifier = JwtVerifier.builder(zone.issuer())
                    .keyring(keyring)
                    .clock(clock)
                    .build();
            assertThatThrownBy(() -> verifier.verify(token))
                    .isInstanceOf(InvalidTokenException.class)
                    .hasCauseInstanceOf(JwksException.KeyNotFound.class);
            int requests = zone.requests().size();
            assertThatThrownBy(() -> verifier.verify(MlDsaVectors.token(ML_DSA_44)))
                    .isInstanceOf(InvalidTokenException.class)
                    .hasMessageContaining("algorithm ML-DSA-44 is not allowed");
            assertThat(zone.requests()).hasSize(requests);
        }
    }

    @Test
    @DisplayName("unregistered kty, OKP and an RSA entry missing n are skipped, and k1 resolves to the RSA key")
    void unregisteredKtyOKPAndAnRSAEntryMissingNAreSkippedAndK1ResolvesToTheRSAKey() throws Exception {
        Map<String, Object> unregistered = new LinkedHashMap<>();
        unregistered.put("kty", "XYZ");
        unregistered.put("kid", "xyz");
        Map<String, Object> okp = new LinkedHashMap<>();
        okp.put("kty", "OKP");
        okp.put("crv", "Ed25519");
        okp.put("kid", "okp");
        okp.put("x", "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo");
        Map<String, Object> rsaWithoutN = new LinkedHashMap<>(k2.toPublicJWK().toJSONObject());
        rsaWithoutN.remove("n");
        rsaWithoutN.put("kid", "no-n");

        try (StubZone zone = StubZone.start().serveDiscovery()) {
            zone.respond("GET", StubZone.JWKS_PATH, 200, jwksWith(k1, List.of(unregistered, okp, rsaWithoutN)));
            JwksKeyring keyring = keyring(zone);

            assertThat(keyring.resolve(zone.issuer(), "k1")).isEqualTo(k1.toRSAPublicKey());
            for (String skipped : List.of("xyz", "okp", "no-n")) {
                assertThatThrownBy(() -> keyring.resolve(zone.issuer(), skipped))
                        .as(skipped)
                        .isInstanceOf(JwksException.KeyNotFound.class);
            }
            assertThat(zone.requests(StubZone.JWKS_PATH)).hasSize(1);
        }
    }

    @ParameterizedTest(name = "{0} first")
    @MethodSource("unusableEntries")
    @DisplayName("an unusable key listed first does not hide an RSA key with the same kid")
    void anUnusableKeyListedFirstDoesNotHideAnRSAKeyWithTheSameKid(String description, Map<String, Object> unusable)
            throws Exception {
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            String jwks = JSONObjectUtils.toJSONString(
                    Map.of("keys", List.of(unusable, k1.toPublicJWK().toJSONObject())));
            zone.respond("GET", StubZone.JWKS_PATH, 200, jwks);

            assertThat(keyring(zone).resolve(zone.issuer(), "k1", "RS256")).isEqualTo(k1.toRSAPublicKey());
            assertThat(zone.requests(StubZone.JWKS_PATH)).hasSize(1);
        }
    }

    @Test
    @DisplayName("RSA and ML-DSA tokens sharing a kid verify with one fetch")
    void rsaAndMLDSATokensSharingAKidVerifyWithOneFetch() throws Exception {
        String kid = MlDsaVectors.kid(ML_DSA_44);
        Map<String, Object> rsa = new LinkedHashMap<>(k1.toPublicJWK().toJSONObject());
        rsa.put("kid", kid);
        FakeZone zone = new FakeZone(MlDsaVectors.ISSUER, List.of(MlDsaVectors.jwk(ML_DSA_44), rsa));
        JwksKeyring keyring = zone.keyring(MlDsaVectors.CLOCK);
        String rsaToken = JwtSigner.of(new SigningKey(k1.toRSAPrivateKey(), kid, MlDsaVectors.ISSUER))
                .sign(MlDsaVectors.claims());
        JwtVerifier.Builder builder = JwtVerifier.builder(MlDsaVectors.ISSUER)
                .audiences(MlDsaVectors.AUDIENCE)
                .clock(MlDsaVectors.CLOCK)
                .keyring(keyring);

        assertThat(builder.build().verify(rsaToken)).isEqualTo(MlDsaVectors.claims());
        JwtVerifier mixed = builder.algorithms("RS256", ML_DSA_44).build();
        assertThat(mixed.verify(MlDsaVectors.token(ML_DSA_44))).isEqualTo(MlDsaVectors.claims());
        assertThat(mixed.verify(rsaToken)).isEqualTo(MlDsaVectors.claims());
        assertThat(zone.jwksFetches).hasValue(1);
    }

    @Test
    @DisplayName("an algorithm mismatch for a known kid does not refetch a fresh key set")
    void anAlgorithmMismatchForAKnownKidDoesNotRefetchAFreshKeySet() {
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            zone.respond("GET", StubZone.JWKS_PATH, 200, rawJwks(List.of(MlDsaVectors.jwk(ML_DSA_44))));
            JwksKeyring keyring = keyring(zone);
            String kid = MlDsaVectors.kid(ML_DSA_44);

            assertThat(keyring.resolve(zone.issuer(), kid, ML_DSA_44)).isNotNull();
            clock.advance(JwksKeyring.DEFAULT_JWKS_REFETCH_COOLDOWN);
            assertThatThrownBy(() -> keyring.resolve(zone.issuer(), kid, ML_DSA_65))
                    .isInstanceOf(JwksException.KeyNotFound.class);
            assertThat(zone.requests(StubZone.JWKS_PATH)).hasSize(1);
        }
    }

    @Test
    @DisplayName("an EC key without alg still needs the ES256 curve")
    void anECKeyWithoutAlgStillNeedsTheES256Curve() throws Exception {
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            Map<String, Object> p384 = new ECKeyGenerator(Curve.P_384)
                    .keyID("ec")
                    .generate()
                    .toPublicJWK()
                    .toJSONObject();
            zone.respond("GET", StubZone.JWKS_PATH, 200, rawJwks(List.of(p384)));

            assertThatThrownBy(() -> keyring(zone).resolve(zone.issuer(), "ec", "ES256"))
                    .isInstanceOf(JwksException.KeyNotFound.class);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {ML_DSA_44, ML_DSA_65, ML_DSA_87})
    @DisplayName("each valid public AKP vector imports under its declared algorithm")
    void eachValidPublicAKPVectorImportsUnderItsDeclaredAlgorithm(String algorithm) {
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            zone.respond("GET", StubZone.JWKS_PATH, 200, jwksWith(k1, List.of(MlDsaVectors.jwk(algorithm))));
            PublicKey key = keyring(zone).resolve(zone.issuer(), MlDsaVectors.kid(algorithm), algorithm);

            assertThat(key.getAlgorithm()).isEqualTo(algorithm);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"malformed", "wrong length", "priv", "missing alg"})
    @DisplayName("a malformed AKP entry is skipped without hiding the RSA key")
    void aMalformedAKPEntryIsSkippedWithoutHidingTheRSAKey(String defect) throws Exception {
        Map<String, Object> akp = new LinkedHashMap<>(MlDsaVectors.jwk(ML_DSA_65));
        switch (defect) {
            case "malformed" -> akp.put("pub", "*");
            case "wrong length" -> akp.put("pub", "AQID");
            case "priv" -> akp.put("priv", null);
            case "missing alg" -> akp.remove("alg");
            default -> throw new AssertionError(defect);
        }
        assertSkipsAkp(akp);
    }

    @Test
    @DisplayName("an AKP entry whose alg is not implemented is skipped")
    void anAKPEntryWhoseAlgIsNotImplementedIsSkipped() throws Exception {
        Map<String, Object> akp = new LinkedHashMap<>(MlDsaVectors.jwk(ML_DSA_65));
        akp.put("alg", "unsupported");
        assertSkipsAkp(akp);
    }

    private void assertSkipsAkp(Map<String, Object> akp) throws Exception {
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            zone.respond("GET", StubZone.JWKS_PATH, 200, jwksWith(k1, List.of(akp)));
            JwksKeyring keyring = keyring(zone);

            assertThat(keyring.resolve(zone.issuer(), "k1", "RS256")).isEqualTo(k1.toRSAPublicKey());
            assertThatThrownBy(() -> keyring.resolve(zone.issuer(), (String) akp.get("kid"), ML_DSA_65))
                    .isInstanceOf(JwksException.KeyNotFound.class);
            assertThat(zone.requests(StubZone.JWKS_PATH)).hasSize(1);
        }
    }

    private static String rawJwks(List<Map<String, Object>> entries) {
        return JSONObjectUtils.toJSONString(Map.of("keys", entries));
    }

    static Stream<Arguments> unusableEntries() {
        return Stream.of(
                Arguments.of("ML-DSA (AKP)", akpEntry("k1")),
                Arguments.of(
                        "OKP",
                        Map.of(
                                "kty",
                                "OKP",
                                "kid",
                                "k1",
                                "crv",
                                "Ed25519",
                                "x",
                                "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")),
                Arguments.of(
                        "oct", Map.of("kty", "oct", "kid", "k1", "k", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")),
                Arguments.of("RSA with unsupported alg", otherRsaEntry("alg", "PS256")),
                Arguments.of("RSA with use=enc", otherRsaEntry("use", "enc")));
    }

    private static Map<String, Object> otherRsaEntry(String field, String value) {
        Map<String, Object> entry = new LinkedHashMap<>(k2.toPublicJWK().toJSONObject());
        entry.put("kid", "k1");
        entry.put(field, value);
        return entry;
    }

    @Test
    @DisplayName("defaults: key_ttl 5 minutes, cooldown 30 seconds, at most 256 keys")
    void defaults() {
        assertThat(JwksKeyring.DEFAULT_KEY_TTL).isEqualTo(Duration.ofMinutes(5));
        assertThat(JwksKeyring.DEFAULT_JWKS_REFETCH_COOLDOWN).isEqualTo(Duration.ofSeconds(30));
        assertThat(JwksKeyring.MAX_KEYS).isEqualTo(256);
    }

    private JwksKeyring keyring(StubZone zone) {
        return JwksKeyring.builder().clock(clock).build();
    }

    private static StubZone zone(RSAKey... keys) {
        StubZone zone = StubZone.start().serveDiscovery();
        serveJwks(zone, keys);
        return zone;
    }

    private static void serveJwks(StubZone zone, RSAKey... keys) {
        zone.respond("GET", StubZone.JWKS_PATH, 200, jwks(keys));
    }

    static String jwks(RSAKey... keys) {
        List<com.nimbusds.jose.jwk.JWK> publics = new ArrayList<>();
        for (RSAKey key : keys) {
            publics.add(key.toPublicJWK());
        }
        return new JWKSet(publics).toString();
    }

    /** A JWKS document holding the RSA key's public half followed by raw entries. */
    private static String jwksWith(RSAKey rsa, List<Map<String, Object>> entries) {
        List<Object> keys = new ArrayList<>();
        keys.add(rsa.toPublicJWK().toJSONObject());
        keys.addAll(entries);
        Map<String, Object> document = new LinkedHashMap<>();
        document.put("keys", keys);
        return JSONObjectUtils.toJSONString(document);
    }

    /** An RFC 9964 ML-DSA-44 public key entry; pub is 1312 random bytes, the ML-DSA-44 size. */
    private static Map<String, Object> akpEntry(String kid) {
        byte[] pub = new byte[1312];
        new SecureRandom().nextBytes(pub);
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("kty", "AKP");
        entry.put("alg", "ML-DSA-44");
        entry.put("kid", kid);
        entry.put("pub", Base64URL.encode(pub).toString());
        return entry;
    }

    private Map<String, Object> tokenClaims(URI issuer) {
        long now = clock.instant().getEpochSecond();
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", issuer.toString());
        claims.put("sub", "user-1");
        claims.put("aud", "https://api.example.com");
        claims.put("client_id", "app-1");
        claims.put("iat", now - 10);
        claims.put("exp", now + 300);
        return claims;
    }

    /** A scripted zone behind a transport, for failure and concurrency rows. */
    private static final class FakeZone {

        static final URI ISSUER = URI.create("https://acme.keycard.cloud");

        final URI issuer;
        final String jwks;
        final AtomicInteger discoveries = new AtomicInteger();
        final AtomicInteger jwksFetches = new AtomicInteger();
        final AtomicInteger failDiscoveryTimes = new AtomicInteger();
        final AtomicInteger failJwksTimes = new AtomicInteger();
        final CountDownLatch firstJwksEntered = new CountDownLatch(1);
        final List<String> log = new CopyOnWriteArrayList<>();
        volatile CountDownLatch jwksGate;
        volatile boolean blockFirstJwks;
        boolean throttleFirstJwks;

        FakeZone(RSAKey... keys) {
            this.issuer = ISSUER;
            this.jwks = jwks(keys);
        }

        FakeZone(URI issuer, List<Map<String, Object>> entries) {
            this.issuer = issuer;
            this.jwks = rawJwks(entries);
        }

        JwksKeyring keyring(Clock clock) {
            KeycardHttpTransport transport = request -> {
                String path = request.uri().getPath();
                log.add(path);
                if (path.startsWith("/.well-known")) {
                    discoveries.incrementAndGet();
                    if (failDiscoveryTimes.getAndDecrement() > 0) {
                        throw new NetworkException("refused", new ConnectException("refused"));
                    }
                    return json("{\"issuer\":\"" + issuer + "\",\"jwks_uri\":\"" + issuer + "/jwks.json\"}");
                }
                int n = jwksFetches.incrementAndGet();
                if (throttleFirstJwks && n == 1) {
                    return new TransportResponse(429, Map.of("Retry-After", List.of("120")), "");
                }
                if (failJwksTimes.getAndDecrement() > 0) {
                    throw new NetworkException("refused", new ConnectException("refused"));
                }
                if (blockFirstJwks && n == 1) {
                    firstJwksEntered.countDown();
                    try {
                        new CountDownLatch(1).await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        throw new NetworkException("interrupted", e);
                    }
                }
                CountDownLatch gate = jwksGate;
                if (gate != null) {
                    try {
                        gate.await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        throw new NetworkException("interrupted", e);
                    }
                }
                return json(jwks);
            };
            return JwksKeyring.builder().transport(transport).clock(clock).build();
        }

        private static TransportResponse json(String body) {
            return new TransportResponse(200, Map.of("content-type", List.of("application/json")), body);
        }
    }
}
