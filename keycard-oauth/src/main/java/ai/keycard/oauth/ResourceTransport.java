package ai.keycard.oauth;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Consumer;
import org.jspecify.annotations.Nullable;

/**
 * A {@link KeycardHttpTransport} that authorizes requests to one resource's origin with a token
 * from a {@link ResourceTokenSource}. For such a request it calls the source, removes every {@code
 * Authorization} header, and sets {@code Authorization: Bearer <token>}. A request to any other
 * origin is sent unchanged and the source is not called, so a human is never prompted for a request
 * that will not carry the token.
 *
 * <pre>{@code
 * KeycardHttpTransport github = ResourceTransport.builder()
 *         .source(AgentTokenSource.builder().build())
 *         .resource("https://api.github.com")
 *         .build();
 * TransportResponse user = github.send(TransportRequest.get(URI.create("https://api.github.com/user"), timeout));
 * }</pre>
 *
 * <p>It is bound to one resource and never derives one from the request URL; a client that calls
 * several resources uses one transport per resource. The origin is the scheme, host and port, with
 * scheme and host compared without regard to case and a default port matching an absent one.
 *
 * <p>A {@link KeycardHttpTransport} follows no redirects, so the caller sees each one and a hop
 * never carries the token on the transport's behalf. Building one calls {@link
 * KeycardHttpTransport#requireRedirectsDisabled()} on the transport it wraps, so a {@link
 * KeycardHttpTransport#of(java.net.http.HttpClient)} over a client that follows redirects is a
 * {@link ConfigurationException} before the source is ever called.
 *
 * <p>It adds no timeout of its own: obtaining the token can wait on a human. An error from the
 * source propagates unwrapped, so {@link AgentException}'s predicates apply to it, and the request
 * is not sent. {@link #send} declares no checked exception, so a source interrupted while waiting
 * surfaces as a {@link NetworkException} whose cause is the {@link InterruptedException}, with the
 * thread's interrupt flag left set, as every {@link KeycardHttpTransport} reports an interrupt.
 */
public final class ResourceTransport implements KeycardHttpTransport {

    private final ResourceTokenSource source;
    private final String resource;
    private final String origin;
    private final List<String> scopes;
    private final KeycardHttpTransport transport;

    private ResourceTransport(ResourceTokenSource source, String resource, String origin, Builder builder) {
        this.source = source;
        this.resource = resource;
        this.origin = origin;
        this.scopes = builder.scopes;
        this.transport = builder.transport;
    }

    /**
     * A builder over {@link KeycardHttpTransport#create()}.
     *
     * @return a new builder
     */
    public static Builder builder() {
        return new Builder();
    }

    @Override
    public TransportResponse send(TransportRequest request) {
        return transport.send(authorize(request));
    }

    @Override
    public TransportResponse sendUnbounded(TransportRequest request) {
        return transport.sendUnbounded(authorize(request));
    }

    @Override
    public TransportResponse sendWithLimit(TransportRequest request, int maxResponseBodyBytes) {
        return transport.sendWithLimit(authorize(request), maxResponseBodyBytes);
    }

    @Override
    public TransportResponse sendWithLimit(
            TransportRequest request, int maxResponseBodyBytes, Consumer<TransportResponse> inspectResponse) {
        return transport.sendWithLimit(authorize(request), maxResponseBodyBytes, inspectResponse);
    }

    @Override
    public void requireRedirectsDisabled() {
        transport.requireRedirectsDisabled();
    }

    private TransportRequest authorize(TransportRequest request) {
        if (!origin.equals(RequestUris.origin(request.uri()))) {
            return request;
        }
        TokenResponse token;
        try {
            token = source.resourceToken(resource, scopes);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new NetworkException(
                    "request to " + RequestUris.displayOrigin(request.uri())
                            + " was interrupted while obtaining its token",
                    e);
        }
        if (token == null || token.accessToken().isEmpty()) {
            throw new KeycardException(source.getClass().getName() + " returned no token and no error for " + resource);
        }
        // TransportRequest keys headers by name as given, so "authorization" can sit beside
        // "Authorization", and both would be sent.
        Map<String, String> headers = new LinkedHashMap<>();
        request.headers().forEach((name, value) -> {
            if (!name.equalsIgnoreCase("Authorization")) {
                headers.put(name, value);
            }
        });
        headers.put("Authorization", "Bearer " + token.accessToken());
        return new TransportRequest(request.method(), request.uri(), headers, request.body(), request.timeout());
    }

    /**
     * Names the resource, never the token.
     *
     * @return a description
     */
    @Override
    public String toString() {
        return "ResourceTransport[resource=" + resource + ", scopes=" + scopes + "]";
    }

    /** Configures a {@link ResourceTransport}. The source and the resource are required. */
    public static final class Builder {

        private @Nullable ResourceTokenSource source;
        private @Nullable String resource;
        private List<String> scopes = List.of();
        private KeycardHttpTransport transport = KeycardHttpTransport.create();

        private Builder() {}

        /**
         * The source that mints the token. Required.
         *
         * @param source the source
         * @return this builder
         */
        public Builder source(ResourceTokenSource source) {
            this.source = Objects.requireNonNull(source, "source");
            return this;
        }

        /**
         * The RFC 8707 resource indicator the token is minted for: an absolute {@code https} URL,
         * or an {@code http} URL whose host is loopback ({@code localhost}, {@code 127.0.0.0/8} or
         * {@code ::1}). Only requests to its origin carry the token. Required.
         *
         * @param resource the resource indicator, passed to the source exactly as given
         * @return this builder
         */
        public Builder resource(String resource) {
            this.resource = Objects.requireNonNull(resource, "resource");
            return this;
        }

        /**
         * The scopes requested alongside the resource.
         *
         * @param scopes the scopes, passed to the source exactly as given
         * @return this builder
         */
        public Builder scopes(List<String> scopes) {
            this.scopes = List.copyOf(scopes);
            return this;
        }

        /**
         * The transport that sends each request, after the token is set.
         *
         * @param transport the transport; defaults to {@link KeycardHttpTransport#create()}
         * @return this builder
         */
        public Builder transport(KeycardHttpTransport transport) {
            this.transport = Objects.requireNonNull(transport, "transport");
            return this;
        }

        /**
         * Builds the transport.
         *
         * @return the transport
         * @throws ConfigurationException when the source or the resource is missing, the resource
         *     is not an absolute {@code https} or {@code http} URL with a host, an {@code http}
         *     resource's host is not loopback, or the wrapped transport follows redirects
         */
        public ResourceTransport build() {
            if (source == null) {
                throw new ConfigurationException("ResourceTransport requires a source");
            }
            if (resource == null || resource.isEmpty()) {
                throw new ConfigurationException("ResourceTransport requires a resource");
            }
            // A resource with no origin, such as a URN, would never match a request, so every
            // request would go out unauthenticated without an error.
            URI uri;
            try {
                uri = new URI(resource);
            } catch (URISyntaxException e) {
                throw new ConfigurationException(
                        "ResourceTransport: resource is not an absolute https or http URL with a host", e);
            }
            String scheme = uri.getScheme();
            if (scheme == null
                    || uri.getHost() == null
                    || !(scheme.equalsIgnoreCase("https") || scheme.equalsIgnoreCase("http"))) {
                throw new ConfigurationException(
                        "ResourceTransport: resource is not an absolute https or http URL with a host");
            }
            if (!RequestUris.validOrigin(uri)) {
                throw new ConfigurationException("ResourceTransport: resource " + RequestUris.displayOrigin(uri)
                        + " is http with a host that is not loopback; the token would be sent in the clear");
            }
            transport.requireRedirectsDisabled();
            return new ResourceTransport(source, resource, Objects.requireNonNull(RequestUris.origin(uri)), this);
        }
    }
}
