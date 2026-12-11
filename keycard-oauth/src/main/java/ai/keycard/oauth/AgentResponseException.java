package ai.keycard.oauth;

import org.jspecify.annotations.Nullable;

/**
 * A 200 {@code IssueToken} response from the Keycard agent that cannot be used: a body over 1 MiB
 * or not a JSON object, a missing, empty or unsendable token, or an unreadable {@code expiresAt}
 * or {@code scopes}. Distinct from {@link AgentException}, the agent refusing. The message never
 * includes the token. Never retryable.
 */
public final class AgentResponseException extends KeycardException {

    private static final long serialVersionUID = 1L;

    /**
     * Creates the exception.
     *
     * @param message what was wrong with the response, never the token
     */
    public AgentResponseException(String message) {
        super(message, null, false);
    }

    /**
     * Creates the exception with a cause.
     *
     * @param message what was wrong with the response, never the token
     * @param cause the underlying failure, or {@code null}
     */
    public AgentResponseException(String message, @Nullable Throwable cause) {
        super(message, cause, false);
    }
}
