package ai.keycard.oauth;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.util.JSONObjectUtils;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.util.Map;
import java.util.Objects;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class MlDsaRfcConformanceTest {

    @ParameterizedTest(name = "RFC 9964 Appendix A.1: {0}")
    @ValueSource(strings = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"})
    void verifyRfcJws(String algorithm) throws Exception {
        try (InputStream resource =
                Objects.requireNonNull(MlDsaRfcConformanceTest.class.getResourceAsStream("/ml-dsa.json"))) {
            Map<String, Object> vectors =
                    JSONObjectUtils.parse(new String(resource.readAllBytes(), StandardCharsets.UTF_8));
            Map<?, ?> vector = (Map<?, ?>) vectors.get(algorithm);
            Map<?, ?> jwk = (Map<?, ?>) vector.get("jwk");
            String[] parts = ((String) vector.get("rfc_jws")).split("\\.");
            byte[] signingInput = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
            MlDsa verifier = Objects.requireNonNull(MlDsa.forAlgorithm(algorithm));
            PublicKey key = verifier.importKey((String) jwk.get("pub"));

            assertThat(verifier.verify(key, signingInput, parts[2])).isTrue();
            assertThat(verifier.verify(new EncodedKey(key.getEncoded()), signingInput, parts[2]))
                    .isTrue();
        }
    }

    private record EncodedKey(byte[] encoded) implements PublicKey {
        @Override
        public String getAlgorithm() {
            return "ML-DSA";
        }

        @Override
        public String getFormat() {
            return "X.509";
        }

        @Override
        public byte[] getEncoded() {
            return encoded;
        }
    }
}
