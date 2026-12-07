package ai.keycard.oauth;

import java.io.IOException;
import java.security.InvalidKeyException;
import java.security.PublicKey;
import java.util.Base64;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.crypto.util.PublicKeyFactory;
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory;
import org.jspecify.annotations.Nullable;

enum MlDsa {
    ML_DSA_44("ML-DSA-44", 1312, MLDSAParameters.ml_dsa_44),
    ML_DSA_65("ML-DSA-65", 1952, MLDSAParameters.ml_dsa_65),
    ML_DSA_87("ML-DSA-87", 2592, MLDSAParameters.ml_dsa_87);

    private final String algorithm;
    private final int publicKeySize;
    private final MLDSAParameters parameters;

    MlDsa(String algorithm, int publicKeySize, MLDSAParameters parameters) {
        this.algorithm = algorithm;
        this.publicKeySize = publicKeySize;
        this.parameters = parameters;
    }

    static @Nullable MlDsa forAlgorithm(String algorithm) {
        return switch (algorithm) {
            case "ML-DSA-44" -> ML_DSA_44;
            case "ML-DSA-65" -> ML_DSA_65;
            case "ML-DSA-87" -> ML_DSA_87;
            default -> null;
        };
    }

    PublicKey importKey(String pub) {
        byte[] raw = Base64.getUrlDecoder().decode(pub);
        if (raw.length != publicKeySize
                || !Base64.getUrlEncoder().withoutPadding().encodeToString(raw).equals(pub)) {
            throw new IllegalArgumentException("invalid public key for " + algorithm);
        }

        return new VerificationKey(this, raw);
    }

    boolean verify(PublicKey key, byte[] signingInput, String signature) throws InvalidKeyException {
        MLDSASigner verifier = new MLDSASigner();
        verifier.init(false, keyParameters(key));
        verifier.update(signingInput, 0, signingInput.length);
        return verifier.verifySignature(Base64.getUrlDecoder().decode(signature));
    }

    private MLDSAPublicKeyParameters keyParameters(PublicKey key) throws InvalidKeyException {
        MlDsa declared = forAlgorithm(key.getAlgorithm());
        if (declared != null && declared != this) {
            throw new InvalidKeyException("key does not match " + algorithm);
        }
        if (key instanceof VerificationKey verificationKey) {
            return verificationKey.parameters();
        }
        byte[] encoded = key.getEncoded();
        if (encoded != null) {
            try {
                if (PublicKeyFactory.createKey(encoded) instanceof MLDSAPublicKeyParameters imported
                        && imported.getParameters() == parameters) {
                    return imported;
                }
            } catch (IOException | IllegalArgumentException e) {
                throw new InvalidKeyException("invalid public key for " + algorithm, e);
            }
        }
        throw new InvalidKeyException("key does not match " + algorithm);
    }

    private record VerificationKey(MlDsa variant, byte[] raw) implements PublicKey {
        private MLDSAPublicKeyParameters parameters() {
            return new MLDSAPublicKeyParameters(variant.parameters, raw);
        }

        @Override
        public String getAlgorithm() {
            return variant.algorithm;
        }

        @Override
        public String getFormat() {
            return "X.509";
        }

        @Override
        public byte[] getEncoded() {
            try {
                return SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(parameters())
                        .getEncoded("DER");
            } catch (IOException e) {
                throw new IllegalStateException("could not encode " + variant.algorithm + " public key", e);
            }
        }
    }
}
