package ai.keycard.oauth;

import org.jspecify.annotations.Nullable;

/**
 * An OAuth error response from the authorization server (RFC 6749 §5.2). HTTP 429 and 5xx are
 * always retryable. For other statuses, retryability follows the OAuth error code and the
 * operation's error policy.
 */
public class OAuthErrorException extends HttpStatusException {

    private static final long serialVersionUID = 1L;

    /** The OAuth {@code error} code. */
    private final String error;
    /** The OAuth {@code error_description}, or {@code null}. */
    private final @Nullable String errorDescription;
    /** The OAuth {@code error_uri}, or {@code null}. */
    private final @Nullable String errorUri;
    /** The authorization server's {@code reason}, or {@code null}. */
    private final @Nullable String reason;

    /**
     * Creates the exception, classifying it from the HTTP status and error code.
     *
     * @param message what failed
     * @param status the HTTP status code
     * @param body the response body
     * @param error the OAuth {@code error} code, such as {@code invalid_grant}
     * @param errorDescription the {@code error_description}, or {@code null}
     * @param errorUri the {@code error_uri}, or {@code null}
     */
    public OAuthErrorException(
            String message,
            int status,
            String body,
            String error,
            @Nullable String errorDescription,
            @Nullable String errorUri) {
        this(message, status, body, error, errorDescription, errorUri, null);
    }

    /**
     * Creates the exception with an optional authorization-server reason.
     *
     * @param message what failed
     * @param status the HTTP status code
     * @param body the response body
     * @param error the OAuth {@code error} code, such as {@code access_denied}
     * @param errorDescription the {@code error_description}, or {@code null}
     * @param errorUri the {@code error_uri}, or {@code null}
     * @param reason the server's {@code reason}, or {@code null}
     */
    public OAuthErrorException(
            String message,
            int status,
            String body,
            String error,
            @Nullable String errorDescription,
            @Nullable String errorUri,
            @Nullable String reason) {
        this(message, status, body, error, errorDescription, errorUri, reason, !OAuthErrorCodes.isPermanent(error));
    }

    /** Creates the exception with a classification an operation overrides locally. */
    OAuthErrorException(
            String message,
            int status,
            String body,
            String error,
            @Nullable String errorDescription,
            @Nullable String errorUri,
            boolean retryable) {
        this(message, status, body, error, errorDescription, errorUri, null, retryable);
    }

    /** Creates the exception with a reason and an operation-specific classification. */
    OAuthErrorException(
            String message,
            int status,
            String body,
            String error,
            @Nullable String errorDescription,
            @Nullable String errorUri,
            @Nullable String reason,
            boolean retryable) {
        super(message, status, body, isRetryableStatus(status) || retryable);
        this.error = error;
        this.errorDescription = errorDescription;
        this.errorUri = errorUri;
        this.reason = reason;
    }

    /**
     * The OAuth {@code error} code.
     *
     * @return the code, such as {@code invalid_grant}
     */
    public String error() {
        return error;
    }

    /**
     * Reports whether the server denied authorization without a transient HTTP status.
     *
     * @return {@code true} for {@code insufficient_authorization} unless the status is 429 or 5xx
     */
    public boolean isInsufficientAuthorization() {
        int status = status();
        return OAuthErrorCodes.INSUFFICIENT_AUTHORIZATION.equals(error)
                && status != 429
                && (status < 500 || status >= 600);
    }

    /**
     * The OAuth {@code error_description}.
     *
     * @return the description, or {@code null} when the server sent none
     */
    public @Nullable String errorDescription() {
        return errorDescription;
    }

    /**
     * The OAuth {@code error_uri}.
     *
     * @return the URI, or {@code null} when the server sent none
     */
    public @Nullable String errorUri() {
        return errorUri;
    }

    /**
     * The authorization server's machine-readable reason.
     *
     * @return the reason, or {@code null} when the server sent none
     */
    public @Nullable String reason() {
        return reason;
    }
}
