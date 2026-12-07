package ai.keycard.oauth.conformance;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

import ai.keycard.oauth.JwksKeyring;
import ai.keycard.oauth.TransportResponse;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.JSONObjectUtils;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.Signature;
import java.text.ParseException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Objects;

final class MlDsaVectors {

    // keycard-sdk-spec#180, specs/jwt-jwks/vectors/ml-dsa.json.
    private static final Map<String, Object> VECTORS = load();
    static final URI ISSUER = URI.create((String) VECTORS.get("trusted_issuer"));
    static final String AUDIENCE = (String) VECTORS.get("audience");
    static final Clock CLOCK =
            Clock.fixed(Instant.ofEpochSecond(((Number) VECTORS.get("clock")).longValue()), ZoneOffset.UTC);
    static final String ML_DSA_44 = "ML-DSA-44";
    static final String ML_DSA_65 = "ML-DSA-65";
    static final String ML_DSA_87 = "ML-DSA-87";

    private MlDsaVectors() {}

    static void assumeSupported(String algorithm) {
        assumeTrue(supported(algorithm), () -> algorithm + " is not supported by this JCA runtime");
    }

    static boolean supported(String algorithm) {
        try {
            KeyFactory.getInstance(algorithm);
            Signature.getInstance(algorithm);
            return true;
        } catch (NoSuchAlgorithmException e) {
            return false;
        }
    }

    static Map<String, Object> jwk(String algorithm) {
        return object(object(VECTORS, algorithm), "jwk");
    }

    static String kid(String algorithm) {
        return (String) jwk(algorithm).get("kid");
    }

    static Map<String, Object> claims() {
        return object(VECTORS, "claims");
    }

    static String token(String algorithm) {
        Map<String, Object> vector = object(VECTORS, algorithm);
        String header = ((String) vector.get("rfc_jws")).split("\\.")[0];
        String payload =
                Base64URL.encode(JSONObjectUtils.toJSONString(claims())).toString();
        return header + "." + payload + "." + vector.get("access_token_signature");
    }

    static JwksKeyring keyring(String algorithm) {
        return JwksKeyring.builder()
                .clock(CLOCK)
                .transport(request -> {
                    Map<String, ?> body = request.uri().getPath().equals("/jwks.json")
                            ? Map.of("keys", List.of(jwk(algorithm)))
                            : Map.of("issuer", ISSUER.toString(), "jwks_uri", ISSUER + "/jwks.json");
                    return new TransportResponse(
                            200,
                            Map.of("content-type", List.of("application/json")),
                            JSONObjectUtils.toJSONString(body));
                })
                .build();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> object(Map<String, Object> parent, String field) {
        return (Map<String, Object>) parent.get(field);
    }

    private static Map<String, Object> load() {
        try (InputStream resource = Objects.requireNonNull(MlDsaVectors.class.getResourceAsStream("/ml-dsa.json"))) {
            return JSONObjectUtils.parse(new String(resource.readAllBytes(), StandardCharsets.UTF_8));
        } catch (IOException | ParseException e) {
            throw new IllegalStateException("could not read ML-DSA vectors", e);
        }
    }
}
