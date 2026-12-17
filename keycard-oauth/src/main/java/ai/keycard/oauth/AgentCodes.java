package ai.keycard.oauth;

import java.util.Set;

/**
 * The Connect error codes the Keycard agent answers {@code IssueToken} with, in the snake_case
 * spelling Connect puts on the wire, and the exported set of retryable codes. Compare {@link
 * AgentException#code()} with these to branch on a code that has no predicate. The agent can
 * answer with any other Connect code; {@link AgentException} carries it as received.
 */
public final class AgentCodes {

    /**
     * Issuance was refused: the human declined, the prompt expired or failed, the authorization
     * server rejected the exchange, or the agent has no session for the requested org and zone. Do
     * not retry automatically: the agent remembers approvals but not declines, so a retry puts the
     * same prompt in front of the human again. See {@link AgentException#isDeclined}.
     */
    public static final String PERMISSION_DENIED = "permission_denied";

    /**
     * The agent is bounding how often it interrupts the human, or too many prompts are already
     * waiting. Back off. See {@link AgentException#isRateLimited}.
     */
    public static final String RESOURCE_EXHAUSTED = "resource_exhausted";

    /**
     * The host has no way to ask a human. Retrying will not help; a caller with another credential
     * falls back to it. See {@link AgentException#isPrompterUnavailable}.
     */
    public static final String FAILED_PRECONDITION = "failed_precondition";

    /**
     * The developer must act first: sign in, authorize the resource interactively, or repair an
     * unusable zone session or device key. The message names the command. See {@link
     * AgentException#isAuthorizationRequired}.
     */
    public static final String UNAUTHENTICATED = "unauthenticated";

    /**
     * The declared app id names no application in the zone. See {@link
     * AgentException#isApplicationNotFound}.
     */
    public static final String NOT_FOUND = "not_found";

    /**
     * A service behind the agent could not be reached. Transient. See {@link
     * AgentException#isUnavailable}.
     */
    public static final String UNAVAILABLE = "unavailable";

    /**
     * The request was malformed, or an app id was declared to an agent that cannot carry it.
     */
    public static final String INVALID_ARGUMENT = "invalid_argument";

    /** The agent failed, or the authorization server returned no token. */
    public static final String INTERNAL = "internal";

    /** The agent returned an error it did not classify. */
    public static final String UNKNOWN = "unknown";

    /** The codes for which repeating the request unchanged could succeed. Every other code is not. */
    public static final Set<String> RETRYABLE = Set.of(RESOURCE_EXHAUSTED, UNAVAILABLE);

    private AgentCodes() {}
}
