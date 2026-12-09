package ai.keycard.oauth;

import org.jspecify.annotations.Nullable;

/**
 * The SDK refused to send a credential (credential-placement.md), and did not send the request
 * that failed. It is never retryable. The same call fails until the zone's configuration, the
 * origin or the redirect changes. The message never includes a secret.
 */
public final class CredentialPlacementException extends KeycardException {

    private static final long serialVersionUID = 1L;

    /** Why placement failed. */
    public enum Reason {
        /** {@code token_type} is not {@code Bearer}, {@code Basic}, {@code Keycard-API-Key} or {@code Keycard-Password}. */
        UNSUPPORTED_TOKEN_TYPE("unsupported_token_type"),
        /** {@code method} breaks a rule. */
        INVALID_METHOD("invalid_method"),
        /** A secret is missing or cannot be sent where {@code method} puts it. */
        INVALID_CREDENTIAL("invalid_credential"),
        /** The resource is an {@code http} URL whose host is not loopback. */
        INVALID_ORIGIN("invalid_origin"),
        /** A request or redirect hop has a {@code .} or {@code ..} path segment. */
        INVALID_PATH("invalid_path"),
        /** More than one resource has the longest path match for a request. */
        AMBIGUOUS_RESOURCE("ambiguous_resource"),
        /** The client followed 10 redirects for one request and got another. */
        TOO_MANY_REDIRECTS("too_many_redirects"),
        /** {@code allow_redirect} refused a redirect from a request with the credential. */
        REDIRECT_REFUSED("redirect_refused");

        private final String code;

        Reason(String code) {
            this.code = code;
        }

        /**
         * The spec's name for this reason.
         *
         * @return a code such as {@code invalid_method}
         */
        public String code() {
            return code;
        }
    }

    /** Why placement failed. */
    private final Reason reason;

    /** The token type being placed, or {@code null}. */
    private final @Nullable String tokenType;

    /**
     * A placement failure.
     *
     * @param reason why placement failed
     * @param tokenType the token type being placed, or {@code null} when the failure is not about
     *     one token
     * @param message what failed, without any secret
     */
    public CredentialPlacementException(Reason reason, @Nullable String tokenType, String message) {
        super(tokenType == null ? message : quoted(tokenType) + ": " + message, null, false);
        this.reason = reason;
        this.tokenType = tokenType;
    }

    /** Quotes a value from a response for a message, escaping characters that are not visible ASCII. */
    static String quoted(String s) {
        StringBuilder out = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= 0x20 && c <= 0x7E && c != '"' && c != '\\') {
                out.append(c);
            } else {
                out.append(String.format("\\u%04x", (int) c));
            }
        }
        return out.append('"').toString();
    }

    /**
     * Why placement failed.
     *
     * @return the reason
     */
    public Reason reason() {
        return reason;
    }

    /**
     * The token type being placed.
     *
     * @return the token type, or {@code null} when the failure is not about one token
     */
    public @Nullable String tokenType() {
        return tokenType;
    }
}
