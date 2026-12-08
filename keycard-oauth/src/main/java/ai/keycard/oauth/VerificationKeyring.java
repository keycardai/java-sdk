package ai.keycard.oauth;

import java.net.URI;
import java.security.PublicKey;

/**
 * Resolves the public key that verifies a token from {@code issuer} signed with {@code kid}
 * and {@code algorithm}.
 * {@link JwksKeyring} resolves from the issuer's published JWKS; a test or an offline deployment
 * can supply keys directly with a lambda.
 */
@FunctionalInterface
public interface VerificationKeyring {

    /**
     * The verification key for a token.
     *
     * @param issuer the token's (already trusted) issuer
     * @param kid the token header's key id
     * @return the public key
     * @throws JwksException when the key can't be resolved
     */
    PublicKey resolve(URI issuer, String kid);

    /**
     * The verification key for a token using the requested algorithm. Override this method to
     * select among multiple keys with the same {@code kid}. The verifier still checks the
     * compatibility of the returned key with the requested algorithm.
     *
     * @param issuer the token's (already trusted) issuer
     * @param kid the token header's key id
     * @param algorithm the token header's algorithm
     * @return the public key
     * @throws JwksException when the key can't be resolved
     */
    default PublicKey resolve(URI issuer, String kid, String algorithm) {
        return resolve(issuer, kid);
    }
}
