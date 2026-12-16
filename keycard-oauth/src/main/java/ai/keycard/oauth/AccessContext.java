package ai.keycard.oauth;

import ai.keycard.oauth.CredentialPlacementException.Reason;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.BiPredicate;
import java.util.function.Predicate;
import org.jspecify.annotations.Nullable;

/**
 * The tokens a grant obtained for one request, one per resource, with each failure recorded
 * rather than thrown (access-context.md).
 *
 * <p>The grant layer builds and fills it before the handler runs; the handler reads it. {@link
 * #access(String)} returns a token or throws; every other reader never throws, so a handler can
 * look at {@link #status()} and decide to proceed, degrade or fail.
 *
 * <pre>{@code
 * AccessContext access = KeycardRequest.accessContext(request);
 * if (access.hasResourceError("https://ledger.example")) {
 *     return degraded();
 * }
 * String token = access.access("https://ledger.example").accessToken();
 * }</pre>
 *
 * <p>{@link #httpClient()} sends requests with these tokens, each to the resource it was granted
 * for.
 *
 * <p>Every method is synchronized, so the grant layer, the handler and {@link #httpClient()} can
 * use one context from several threads.
 */
public final class AccessContext {

    /** A context's overall outcome. */
    public enum Status {
        /** Every exchange succeeded. */
        SUCCESS,
        /** At least one resource failed; others may have tokens. */
        PARTIAL_ERROR,
        /** A context-wide error is set. */
        ERROR
    }

    /**
     * Every recorded error.
     *
     * @param resources per-resource errors
     * @param error the context-wide error, if any
     */
    public record Errors(Map<String, KeycardException> resources, Optional<KeycardException> error) {

        /**
         * Freezes the map.
         *
         * @param resources per-resource errors
         * @param error the context-wide error
         */
        public Errors {
            resources = Map.copyOf(resources);
            Objects.requireNonNull(error, "error");
        }
    }

    private final Map<String, TokenResponse> tokens = new LinkedHashMap<>();
    private final Map<String, KeycardException> resourceErrors = new LinkedHashMap<>();
    private @Nullable KeycardException error;

    /** An empty context. */
    public AccessContext() {}

    /**
     * A context seeded with successful exchanges.
     *
     * @param tokens tokens by resource
     */
    public AccessContext(Map<String, TokenResponse> tokens) {
        setBulkTokens(tokens);
    }

    /**
     * The token for a resource.
     *
     * @param resource the resource identifier
     * @return the exchanged token
     * @throws ResourceAccessException when a context-wide error is set, the resource failed, or it
     *     was never granted
     */
    public synchronized TokenResponse access(String resource) {
        if (error != null) {
            throw new ResourceAccessException(
                    "token access failed for " + resource + ": a context-wide error is set",
                    resource,
                    ResourceAccessException.ErrorType.GLOBAL_ERROR,
                    List.of(),
                    error);
        }
        KeycardException failure = resourceErrors.get(resource);
        if (failure != null) {
            throw new ResourceAccessException(
                    "the exchange for " + resource + " failed",
                    resource,
                    ResourceAccessException.ErrorType.RESOURCE_ERROR,
                    List.of(),
                    failure);
        }
        TokenResponse token = tokens.get(resource);
        if (token == null) {
            throw new ResourceAccessException(
                    "no token for " + resource + "; it was not granted",
                    resource,
                    ResourceAccessException.ErrorType.MISSING_TOKEN,
                    new ArrayList<>(tokens.keySet()),
                    null);
        }
        return token;
    }

    /**
     * The recorded error for one resource.
     *
     * @param resource the resource identifier
     * @return the error, empty when the resource succeeded or wasn't granted
     */
    public synchronized Optional<KeycardException> resourceError(String resource) {
        return Optional.ofNullable(resourceErrors.get(resource));
    }

    /**
     * The context-wide error.
     *
     * @return the error, empty when none is set
     */
    public synchronized Optional<KeycardException> error() {
        return Optional.ofNullable(error);
    }

    /**
     * Every recorded error.
     *
     * @return a snapshot of the per-resource errors and the context-wide error
     */
    public synchronized Errors errors() {
        return new Errors(resourceErrors, Optional.ofNullable(error));
    }

    /**
     * Whether one resource failed.
     *
     * @param resource the resource identifier
     * @return {@code true} when it has a recorded error
     */
    public synchronized boolean hasResourceError(String resource) {
        return resourceErrors.containsKey(resource);
    }

    /**
     * Whether a context-wide error is set.
     *
     * @return {@code true} when one is set; per-resource errors don't count
     */
    public synchronized boolean hasError() {
        return error != null;
    }

    /**
     * Whether anything failed.
     *
     * @return {@code true} when a context-wide error or any per-resource error is set
     */
    public synchronized boolean hasErrors() {
        return error != null || !resourceErrors.isEmpty();
    }

    /**
     * The overall outcome.
     *
     * @return {@link Status#ERROR} with a context-wide error, {@link Status#PARTIAL_ERROR} with any
     *     per-resource error, {@link Status#SUCCESS} otherwise
     */
    public synchronized Status status() {
        if (error != null) {
            return Status.ERROR;
        }
        return resourceErrors.isEmpty() ? Status.SUCCESS : Status.PARTIAL_ERROR;
    }

    /**
     * The resources that have tokens.
     *
     * @return their identifiers, in the order they were recorded
     */
    public synchronized List<String> successfulResources() {
        return List.copyOf(tokens.keySet());
    }

    /**
     * The resources that failed.
     *
     * @return their identifiers, in the order they were recorded
     */
    public synchronized List<String> failedResources() {
        return List.copyOf(resourceErrors.keySet());
    }

    /**
     * Records a token, clearing any error recorded for the resource.
     *
     * @param resource the resource identifier
     * @param token the exchanged token
     */
    public synchronized void setToken(String resource, TokenResponse token) {
        Objects.requireNonNull(resource, "resource");
        Objects.requireNonNull(token, "token");
        resourceErrors.remove(resource);
        tokens.put(resource, token);
    }

    /**
     * Records several tokens.
     *
     * @param tokens tokens by resource
     */
    public synchronized void setBulkTokens(Map<String, TokenResponse> tokens) {
        tokens.forEach(this::setToken);
    }

    /**
     * Records a resource's failure, clearing any token recorded for it.
     *
     * @param resource the resource identifier
     * @param failure the upstream error
     */
    public synchronized void setResourceError(String resource, KeycardException failure) {
        Objects.requireNonNull(resource, "resource");
        Objects.requireNonNull(failure, "failure");
        tokens.remove(resource);
        resourceErrors.put(resource, failure);
    }

    /**
     * Records a context-wide error.
     *
     * @param failure the error
     */
    public synchronized void setError(KeycardException failure) {
        this.error = Objects.requireNonNull(failure, "failure");
    }

    /**
     * An HTTP client that sends each granted token to the resource it was granted for, with {@link
     * TokenPresentation#defaultAllowHeader(String)} and {@link
     * TokenPresentation#defaultAllowRedirect(URI, URI)}. {@link #httpClientBuilder()} sets other
     * rules or a base client.
     *
     * <p>For each request, the client:
     *
     * <ul>
     *   <li>throws the {@link ResourceAccessException} {@code global_error} when a context-wide
     *       error is set, and sends nothing;
     *   <li>refuses a path with a {@code .} or {@code ..} segment, after one percent-decoding, with
     *       {@code invalid_path};
     *   <li>picks the resource with the longest path the request falls under, on the same scheme,
     *       host and port, among the resources with a token or a recorded error. Two resources with
     *       that longest path fail with {@code ambiguous_resource};
     *   <li>sends a request that falls under no resource unchanged;
     *   <li>otherwise calls {@link #access(String)} when it sends, places the token with {@link
     *       TokenPresentation#of(TokenResponse, Predicate)}, removes every {@code Authorization}
     *       header, and replaces each header, query parameter and cookie that has the name of a
     *       placed field.
     * </ul>
     *
     * <p>The client follows redirects itself, at most 10 for one request. A hop gets the credential
     * only while every hop stays under the original request's resource. Before it follows a
     * redirect from a request with the credential, it calls {@code allow_redirect}, and fails with
     * {@code redirect_refused} when that returns {@code false}. All redirect hops have their
     * {@code Authorization} headers removed before any credential is applied. A hop without
     * the credential has every header, query parameter and cookie with a placed field's name
     * removed, and a hop to another origin has its {@code Cookie} headers removed. Like {@link
     * HttpClient.Redirect#NORMAL}, it follows a redirect only when the scheme stays the same or
     * becomes {@code https}. Otherwise it returns the redirect response.
     *
     * <p>The client leaves the placed fields out of the response's {@code Location} header, {@link
     * java.net.http.HttpResponse#request()}, {@link java.net.http.HttpResponse#uri()} and {@link
     * java.net.http.HttpResponse#previousResponse()}. It also leaves them out of the response
     * information a body handler gets and the initiating request a push promise handler gets. On
     * failure it throws {@link CredentialPlacementException} or {@link ResourceAccessException},
     * and does not send the hop that failed. Code that knows only {@link HttpClient} can use the
     * client. It uses tokens set after it was created. It does not open WebSockets.
     *
     * @return a client over the JDK {@link HttpClient} that every context shares. That client
     *     does not follow redirects and connects within {@link
     *     KeycardHttpTransport#DEFAULT_TIMEOUT}. Closing the returned client does not close it.
     */
    public HttpClient httpClient() {
        return httpClientBuilder().build();
    }

    /**
     * Configures the client {@link #httpClient()} returns.
     *
     * @return a builder for a client over this context
     */
    public HttpClientBuilder httpClientBuilder() {
        return new HttpClientBuilder(this);
    }

    /** Configures an {@link AccessContext#httpClient()} client. */
    public static final class HttpClientBuilder {

        private final AccessContext context;
        private @Nullable HttpClient baseClient;
        private Predicate<String> allowHeader = TokenPresentation::defaultAllowHeader;
        private BiPredicate<URI, URI> allowRedirect = TokenPresentation::defaultAllowRedirect;

        private HttpClientBuilder(AccessContext context) {
            this.context = context;
        }

        /**
         * The JDK client that sends each hop, for a proxy, an SSL context or mTLS. It must use
         * {@link HttpClient.Redirect#NEVER} and must not have a cookie handler or authenticator.
         * A proxy that requires authentication is not supported: the JDK client answers a proxy's
         * {@code 407} response only through its {@link java.net.Authenticator}, which this client
         * refuses. Closing the built client does not close it. Without this setting, the built
         * client uses one JDK client that every context shares.
         *
         * @param baseClient the client to send through
         * @return this builder
         */
        public HttpClientBuilder baseClient(HttpClient baseClient) {
            this.baseClient = Objects.requireNonNull(baseClient, "baseClient");
            return this;
        }

        /**
         * Decides whether a {@code method} may put a value in a header. Call {@link
         * TokenPresentation#defaultAllowHeader(String)} from a stricter rule to keep refusing the
         * names it refuses.
         *
         * @param allowHeader called with each header name a {@code method} names
         * @return this builder
         */
        public HttpClientBuilder allowHeader(Predicate<String> allowHeader) {
            this.allowHeader = Objects.requireNonNull(allowHeader, "allowHeader");
            return this;
        }

        /**
         * Decides whether the client may follow a redirect from a request with the credential.
         * Both URLs leave out placed query parameters.
         *
         * @param allowRedirect called with the URL that answered with the redirect and the next
         *     hop's URL
         * @return this builder
         */
        public HttpClientBuilder allowRedirect(BiPredicate<URI, URI> allowRedirect) {
            this.allowRedirect = Objects.requireNonNull(allowRedirect, "allowRedirect");
            return this;
        }

        /**
         * Builds the client.
         *
         * @return the client
         * @throws ConfigurationException when the base client follows redirects or has a cookie
         *     handler or authenticator
         */
        public HttpClient build() {
            HttpClient base = baseClient != null ? baseClient : DefaultBase.CLIENT;
            return new CredentialHttpClient(context, base, allowHeader, allowRedirect);
        }
    }

    /**
     * The base client of every {@link #httpClient()} built without {@link
     * HttpClientBuilder#baseClient(HttpClient)}. One client keeps one connection pool and one
     * selector thread for all contexts. NEVER close it.
     */
    private static final class DefaultBase {
        static final HttpClient CLIENT = HttpClient.newBuilder()
                .connectTimeout(KeycardHttpTransport.DEFAULT_TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    /** The resource a request falls under, and its parsed URL. */
    record Route(String resource, URI uri) {}

    /**
     * The resource a request falls under (access-context.md, Matching).
     *
     * @return the route, or {@code null} when the request falls under no resource
     * @throws CredentialPlacementException {@code ambiguous_resource} when two resources have the
     *     longest path match
     */
    synchronized @Nullable Route route(URI request) {
        String origin = RequestUris.origin(request);
        if (origin == null) {
            return null;
        }
        String path = RequestUris.normalizePath(Objects.requireNonNullElse(request.getRawPath(), ""));
        Set<String> resources = new LinkedHashSet<>(tokens.keySet());
        resources.addAll(resourceErrors.keySet());
        Route best = null;
        int bestLength = -1;
        boolean tied = false;
        for (String resource : resources) {
            URI uri;
            try {
                uri = new URI(resource);
            } catch (URISyntaxException e) {
                continue;
            }
            String scheme = uri.getScheme() == null ? "" : Ascii.toLowerCase(uri.getScheme());
            if (!(scheme.equals("https") || scheme.equals("http")) || !origin.equals(RequestUris.origin(uri))) {
                continue;
            }
            String prefix = RequestUris.normalizePath(Objects.requireNonNullElse(uri.getRawPath(), ""));
            if (prefix.endsWith("/")) {
                prefix = prefix.substring(0, prefix.length() - 1);
            }
            if (!path.equals(prefix) && !path.startsWith(prefix + "/")) {
                continue;
            }
            if (prefix.length() > bestLength) {
                best = new Route(resource, uri);
                bestLength = prefix.length();
                tied = false;
            } else if (prefix.length() == bestLength) {
                tied = true;
            }
        }
        if (tied) {
            throw new CredentialPlacementException(
                    Reason.AMBIGUOUS_RESOURCE,
                    null,
                    "more than one resource has the longest path match for a request to "
                            + RequestUris.displayOrigin(request));
        }
        return best;
    }

    /**
     * Throws when a context-wide error is set. {@link #httpClient()} checks this for every request,
     * whether or not it falls under a resource.
     */
    synchronized void requireNoGlobalError(URI request) {
        if (error != null) {
            String origin = RequestUris.displayOrigin(request);
            throw new ResourceAccessException(
                    "request to " + origin + " refused: a context-wide error is set",
                    origin,
                    ResourceAccessException.ErrorType.GLOBAL_ERROR,
                    List.of(),
                    error);
        }
    }

    /**
     * Names the resources and the status, never a token.
     *
     * @return a description without tokens
     */
    @Override
    public synchronized String toString() {
        return "AccessContext[status=" + status() + ", successful=" + tokens.keySet() + ", failed="
                + resourceErrors.keySet() + "]";
    }
}
