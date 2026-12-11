package ai.keycard.oauth;

import java.util.List;

/**
 * Supplies an access token for a named resource. The resource is an RFC 8707 resource indicator.
 * {@link AgentTokenSource} is the implementation over the local Keycard agent, and {@link
 * ResourceTransport} attaches a source's token to requests sent to the resource.
 */
@FunctionalInterface
public interface ResourceTokenSource {

    /**
     * A token for {@code resource} carrying {@code scopes}. Blocks until the token is available,
     * which can mean waiting on a human approving a prompt; interrupt the calling thread to stop
     * waiting.
     *
     * @param resource the resource indicator, sent exactly as given
     * @param scopes the scopes to request, sent exactly as given; may be empty
     * @return the token
     * @throws InterruptedException when the calling thread is interrupted while waiting
     */
    TokenResponse resourceToken(String resource, List<String> scopes) throws InterruptedException;

    /**
     * A token for {@code resource} with no scopes requested.
     *
     * @param resource the resource indicator, sent exactly as given
     * @return the token
     * @throws InterruptedException when the calling thread is interrupted while waiting
     */
    default TokenResponse resourceToken(String resource) throws InterruptedException {
        return resourceToken(resource, List.of());
    }
}
