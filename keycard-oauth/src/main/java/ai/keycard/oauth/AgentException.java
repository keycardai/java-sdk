package ai.keycard.oauth;

import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Objects;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * The Keycard agent refused to issue a token: a non-200 {@code IssueToken} response carrying a
 * Connect error. {@link #getMessage()} is the agent's explanation as sent, which names the remedy
 * where there is one. Retryable for {@link AgentCodes#RETRYABLE} only.
 *
 * <p>The static predicates walk the {@link Throwable#getCause()} chain, so an agent error a
 * caller wrapped still matches.
 */
public final class AgentException extends KeycardException {

    private static final long serialVersionUID = 1L;

    /** The Connect error code. */
    private final String code;

    /**
     * Creates the exception, classifying it from the code.
     *
     * @param code the Connect error code, in snake_case
     * @param message the agent's explanation, possibly empty
     */
    public AgentException(String code, String message) {
        super(Objects.requireNonNull(message, "message"), null, AgentCodes.RETRYABLE.contains(code));
        this.code = Objects.requireNonNull(code, "code");
    }

    /**
     * The Connect error code, in the snake_case spelling Connect puts on the wire.
     *
     * @return the code, compared with {@link AgentCodes}
     */
    public String code() {
        return code;
    }

    /**
     * Whether the agent refused issuance ({@link AgentCodes#PERMISSION_DENIED}).
     *
     * @param error the error, or any error wrapping it
     * @return {@code true} when an agent error with that code is in the cause chain
     */
    public static boolean isDeclined(@Nullable Throwable error) {
        return hasCode(error, AgentCodes.PERMISSION_DENIED);
    }

    /**
     * Whether the agent is bounding its prompts ({@link AgentCodes#RESOURCE_EXHAUSTED}).
     *
     * @param error the error, or any error wrapping it
     * @return {@code true} when an agent error with that code is in the cause chain
     */
    public static boolean isRateLimited(@Nullable Throwable error) {
        return hasCode(error, AgentCodes.RESOURCE_EXHAUSTED);
    }

    /**
     * Whether the host has no way to ask a human ({@link AgentCodes#FAILED_PRECONDITION}).
     *
     * @param error the error, or any error wrapping it
     * @return {@code true} when an agent error with that code is in the cause chain
     */
    public static boolean isPrompterUnavailable(@Nullable Throwable error) {
        return hasCode(error, AgentCodes.FAILED_PRECONDITION);
    }

    /**
     * Whether the developer must act first ({@link AgentCodes#UNAUTHENTICATED}).
     *
     * @param error the error, or any error wrapping it
     * @return {@code true} when an agent error with that code is in the cause chain
     */
    public static boolean isAuthorizationRequired(@Nullable Throwable error) {
        return hasCode(error, AgentCodes.UNAUTHENTICATED);
    }

    /**
     * Whether the declared app id names no application in the zone ({@link AgentCodes#NOT_FOUND}).
     *
     * @param error the error, or any error wrapping it
     * @return {@code true} when an agent error with that code is in the cause chain
     */
    public static boolean isApplicationNotFound(@Nullable Throwable error) {
        return hasCode(error, AgentCodes.NOT_FOUND);
    }

    /**
     * Whether a service behind the agent could not be reached ({@link AgentCodes#UNAVAILABLE}).
     *
     * @param error the error, or any error wrapping it
     * @return {@code true} when an agent error with that code is in the cause chain
     */
    public static boolean isUnavailable(@Nullable Throwable error) {
        return hasCode(error, AgentCodes.UNAVAILABLE);
    }

    private static boolean hasCode(@Nullable Throwable error, String code) {
        // A cause chain can loop through initCause, so stop at the first repeat.
        Set<Throwable> seen = Collections.newSetFromMap(new IdentityHashMap<>());
        for (Throwable current = error; current != null && seen.add(current); current = current.getCause()) {
            if (current instanceof AgentException agent) {
                return agent.code.equals(code);
            }
        }
        return false;
    }
}
