package ai.keycard.oauth;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;
import org.jspecify.annotations.Nullable;

enum MlDsa {
    ML_DSA_44("ML-DSA-44", 1312, 17),
    ML_DSA_65("ML-DSA-65", 1952, 18),
    ML_DSA_87("ML-DSA-87", 2592, 19);

    private final String algorithm;
    private final int publicKeySize;
    private final int oidSuffix;

    MlDsa(String algorithm, int publicKeySize, int oidSuffix) {
        this.algorithm = algorithm;
        this.publicKeySize = publicKeySize;
        this.oidSuffix = oidSuffix;
    }

    static @Nullable MlDsa forAlgorithm(String algorithm) {
        return switch (algorithm) {
            case "ML-DSA-44" -> ML_DSA_44;
            case "ML-DSA-65" -> ML_DSA_65;
            case "ML-DSA-87" -> ML_DSA_87;
            default -> null;
        };
    }

    void requireSupport() {
        try {
            KeyFactory.getInstance(algorithm);
            Signature.getInstance(algorithm);
        } catch (NoSuchAlgorithmException e) {
            throw new ConfigurationException("algorithm " + algorithm + " is not supported by this Java runtime", e);
        }
    }

    PublicKey importKey(String pub) throws GeneralSecurityException {
        byte[] raw = Base64.getUrlDecoder().decode(pub);
        if (raw.length != publicKeySize
                || !Base64.getUrlEncoder().withoutPadding().encodeToString(raw).equals(pub)) {
            throw new IllegalArgumentException("invalid public key for " + algorithm);
        }

        // RFC 9881 SubjectPublicKeyInfo: parameter-set OID, no parameters, raw key BIT STRING.
        byte[] encoded = ByteBuffer.allocate(22 + raw.length)
                .putShort((short) 0x3082)
                .putShort((short) (18 + raw.length))
                .put(HexFormat.of().parseHex("300b06096086480165030403"))
                .put((byte) oidSuffix)
                .putShort((short) 0x0382)
                .putShort((short) (1 + raw.length))
                .put((byte) 0)
                .put(raw)
                .array();
        return KeyFactory.getInstance(algorithm).generatePublic(new X509EncodedKeySpec(encoded));
    }

    boolean verify(PublicKey key, byte[] signingInput, String signature) throws GeneralSecurityException {
        Signature verifier = Signature.getInstance(algorithm);
        verifier.initVerify(key);
        verifier.update(signingInput);
        return verifier.verify(Base64.getUrlDecoder().decode(signature));
    }
}
