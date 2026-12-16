package ai.keycard.mcp;

import ai.keycard.oauth.AccessContext;
import ai.keycard.oauth.ClientSecret;
import ai.keycard.oauth.ConfigurationException;
import ai.keycard.oauth.Credential;
import ai.keycard.oauth.KeycardException;
import ai.keycard.oauth.KeycardHttpTransport;
import ai.keycard.oauth.TokenExchangeClient;
import ai.keycard.oauth.TokenResponse;
import ai.keycard.oauth.TokenVerifier;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import org.jspecify.annotations.Nullable;

/**
 * The delegated-access side of an MCP server: holds the zone and the application credential,
 * builds the inbound {@link TokenVerifier}, and hands out {@linkplain #grant(String...) grant
 * filters} that exchange the caller's token for one token per downstream resource.
 *
 * <pre>{@code
 * AuthProvider provider = AuthProvider.builder(URI.create("https://acme.keycard.cloud"))
 *         .credential(ClientSecret.of(clientId, clientSecret))
 *         .resourceIdentifier("https://mcp.example.com/mcp")
 *         .build();
 *
 * context.addFilter(new FilterHolder(RequireBearerAuthFilter.builder(provider).build()), "/mcp/*", REQUEST);
 * context.addFilter(new FilterHolder(provider.grant("https://api.example.com")), "/mcp/*", REQUEST);
 * }</pre>
 *
 * <p>A multi-zone {@link ClientSecret} makes the provider multi-zone: the verifier trusts every
 * zone the credential holds, and a grant exchanges at the zone that issued the caller's token.
 * Safe to share between threads.
 */
public final class AuthProvider {

    private final URI zoneUrl;
    private final List<URI> issuers;
    private final TokenVerifier tokenVerifier;
    private final ResourceBinding resourceBinding;
    private final KeycardHttpTransport metadataTransport;
    private final Duration metadataTimeout;
    private final @Nullable Credential credential;
    private final Clock clock;
    private final @Nullable BearerTokenIntrospection introspection;
    private final TokenExchangeClient exchangeClient;

    private AuthProvider(Builder builder) {
        this.zoneUrl = builder.zoneUrl;
        this.metadataTransport = builder.transport;
        this.metadataTimeout = builder.fetchTimeout;
        this.credential = builder.credential;
        this.clock = builder.clock;
        this.resourceBinding = ResourceBinding.forVerifier(zoneUrl, builder.binding, List.of(builder.audiences));
        Set<URI> trusted = new LinkedHashSet<>();
        trusted.add(zoneUrl);
        if (builder.credential instanceof ClientSecret secret) {
            trusted.addAll(secret.zones());
        }
        Map<URI, String> zonalAudiences = resourceBinding.zonalAudiences();
        if (!zonalAudiences.isEmpty()) {
            if (builder.credential instanceof ClientSecret secret
                    && !zonalAudiences.keySet().containsAll(secret.zones())) {
                throw new ConfigurationException(
                        "resourceIdentifiersByZone must cover every trusted credential issuer");
            }
            trusted = new LinkedHashSet<>(zonalAudiences.keySet());
        }
        this.issuers = List.copyOf(trusted);

        TokenVerifier.Builder verifier = TokenVerifier.builder(issuers.toArray(URI[]::new))
                .transport(builder.transport)
                .fetchTimeout(builder.fetchTimeout)
                .clock(builder.clock);
        if (builder.algorithms != null) {
            verifier.algorithms(builder.algorithms);
        }
        if (!resourceBinding.isLegacy()) {
            verifier.requireExplicitResourceBinding();
        }
        if (resourceBinding.requiresZone()) {
            verifier.audiencesByIssuer(zonalAudiences);
        } else if (!resourceBinding.expectedAudiences().isEmpty()) {
            verifier.audiences(resourceBinding.expectedAudiences().toArray(String[]::new));
        } else {
            verifier.allowAnyAudience();
        }
        this.tokenVerifier = verifier.build();
        this.introspection = builder.introspect ? createIntrospection(credential, metadataTimeout) : null;
        if (resourceBinding.isLegacy()) {
            ResourceBinding.warnLegacy();
        }

        TokenExchangeClient.Builder exchange = TokenExchangeClient.builder(zoneUrl)
                .transport(builder.transport)
                .fetchTimeout(builder.fetchTimeout)
                .clock(builder.clock);
        if (builder.credential != null) {
            exchange.credential(builder.credential);
        }
        this.exchangeClient = exchange.build();
    }

    /**
     * A builder for a provider in one zone.
     *
     * @param zoneUrl the zone's issuer, such as {@code https://acme.keycard.cloud}
     * @return a new builder
     */
    public static Builder builder(URI zoneUrl) {
        return new Builder(zoneUrl);
    }

    /**
     * The verifier for inbound bearer tokens, trusting every zone this provider serves.
     * Build servlet filters with {@link RequireBearerAuthFilter#builder(AuthProvider)} to share
     * this provider's audience and discovery binding.
     *
     * @return the shared verifier
     */
    public TokenVerifier tokenVerifier() {
        return tokenVerifier;
    }

    /**
     * The bearer status check using this provider's application credential.
     *
     * @param required whether the integration explicitly enables introspection
     * @return the status check, or empty when neither the provider nor the integration enables it
     * @throws ConfigurationException if introspection is enabled without a suitable credential
     */
    public Optional<BearerTokenIntrospection> bearerTokenIntrospection(boolean required) {
        return Optional.ofNullable(
                introspection != null || !required ? introspection : createIntrospection(credential, metadataTimeout));
    }

    BearerTokenIntrospection createIntrospection(@Nullable Credential override, @Nullable Duration timeout) {
        return new BearerTokenIntrospection(
                issuers,
                override == null ? credential : override,
                metadataTransport,
                timeout == null ? metadataTimeout : timeout,
                clock);
    }

    /**
     * The resource binding shared by verification, challenges and discovery.
     *
     * @return the configured resource binding
     */
    public ResourceBinding resourceBinding() {
        return resourceBinding;
    }

    /**
     * Configures a protected-resource servlet with this provider's resource binding.
     *
     * @return the metadata servlet builder
     */
    public ProtectedResourceMetadataServlet.Builder protectedResourceMetadata() {
        return ProtectedResourceMetadataServlet.builder(zoneUrl, resourceBinding);
    }

    /**
     * Creates a proxy for this provider's configured authorization server metadata.
     *
     * @return the metadata proxy servlet
     */
    public AuthorizationServerMetadataServlet authorizationServerMetadata() {
        return AuthorizationServerMetadataServlet.of(zoneUrl, resourceBinding, metadataTransport, metadataTimeout);
    }

    /**
     * The zones this provider trusts: its zone URL, plus every zone of a multi-zone credential.
     *
     * @return the issuers
     */
    public List<URI> issuers() {
        return issuers;
    }

    /**
     * A filter that exchanges the verified caller's token for one token per resource before the
     * handler runs. It must sit behind {@link RequireBearerAuthFilter}.
     *
     * @param resources the downstream resources, as absolute URIs
     * @return the filter; configure impersonation and scopes with its {@code with} methods
     * @throws ConfigurationException when no resource is given or one isn't an absolute URI
     */
    public GrantFilter grant(String... resources) {
        return new GrantFilter(this, List.of(resources), null, resource -> null);
    }

    /**
     * Exchanges a subject token for one token per resource at this provider's zone.
     *
     * @param subjectToken the caller's access token
     * @param resources the downstream resources
     * @return a new context holding each token or each resource's error; it never throws for a
     *     failed exchange
     */
    public AccessContext exchangeTokens(String subjectToken, String... resources) {
        return exchangeTokensForZone(zoneUrl, subjectToken, resources);
    }

    /**
     * Exchanges a subject token for one token per resource at one of this provider's zones.
     *
     * @param issuer the zone to exchange at
     * @param subjectToken the caller's access token
     * @param resources the downstream resources
     * @return a new context holding each token or each resource's error, or a context-wide error
     *     when this provider doesn't serve the zone
     */
    public AccessContext exchangeTokensForZone(URI issuer, String subjectToken, String... resources) {
        AccessContext context = new AccessContext();
        exchange(context, issuer.toString(), subjectToken, List.of(resources), null, resource -> null);
        return context;
    }

    /**
     * Exchanges a verified caller's token for one token per resource at the zone that issued it,
     * recording each token or failure in {@code into}. Framework integrations call this with the
     * token their own verification produced; it never throws for a failed exchange.
     *
     * @param into the context to fill; tokens and errors from earlier grants stay
     * @param tokenIssuer the {@code iss} of the caller's verified token
     * @param subjectToken the caller's raw token
     * @param resources the downstream resources, as absolute URIs
     * @param scopes the space-separated scopes to request per resource, or {@code null} for the
     *     server's defaults
     * @throws ConfigurationException when no resource is given or one isn't an absolute URI
     */
    public void exchangeInto(
            AccessContext into,
            String tokenIssuer,
            String subjectToken,
            List<String> resources,
            Function<String, @Nullable String> scopes) {
        exchange(into, tokenIssuer, subjectToken, checkResources(resources), null, scopes);
    }

    /**
     * Fills {@code context} with one exchange per resource. Each failure is recorded against its
     * resource; a zone this provider doesn't serve is recorded as a context-wide error.
     */
    void exchange(
            AccessContext context,
            String tokenIssuer,
            String subjectToken,
            List<String> resources,
            @Nullable String userIdentifier,
            Function<String, @Nullable String> scopes) {
        Optional<URI> zone = served(tokenIssuer);
        if (zone.isEmpty()) {
            context.setError(new ConfigurationException(
                    "the caller's token was issued by " + tokenIssuer + ", a zone this provider doesn't serve"));
            return;
        }
        TokenExchangeClient client = zone.get().equals(zoneUrl) ? exchangeClient : exchangeClient.forZone(zone.get());
        for (String resource : resources) {
            URI target = URI.create(resource);
            String scope = scopes.apply(resource);
            try {
                TokenResponse token = userIdentifier != null
                        ? client.impersonate(userIdentifier, target, scope)
                        : client.exchangeToken(subjectToken, target, scope);
                context.setToken(resource, token);
            } catch (KeycardException e) {
                context.setResourceError(resource, e);
            }
        }
    }

    private Optional<URI> served(String tokenIssuer) {
        String wanted = stripSlash(tokenIssuer);
        for (URI issuer : issuers) {
            if (stripSlash(issuer.toString()).equals(wanted)) {
                return Optional.of(issuer);
            }
        }
        return Optional.empty();
    }

    static List<String> checkResources(List<String> resources) {
        if (resources.isEmpty()) {
            throw new ConfigurationException("a grant needs at least one resource");
        }
        List<String> checked = new ArrayList<>(resources.size());
        for (String resource : resources) {
            Objects.requireNonNull(resource, "resource");
            URI uri;
            try {
                uri = URI.create(resource);
            } catch (IllegalArgumentException e) {
                throw new ConfigurationException("the resource " + resource + " is not a valid URI", e);
            }
            if (!uri.isAbsolute()) {
                throw new ConfigurationException("the resource " + resource + " must be an absolute URI");
            }
            checked.add(resource);
        }
        return List.copyOf(checked);
    }

    private static String stripSlash(String value) {
        return value.endsWith("/") ? value.substring(0, value.length() - 1) : value;
    }

    /** Configures an {@link AuthProvider}. */
    public static final class Builder {

        private final URI zoneUrl;
        private final ResourceBinding.Options binding = new ResourceBinding.Options();
        private @Nullable Credential credential;
        private boolean introspect;
        private String[] audiences = new String[0];
        private String @Nullable [] algorithms;
        private KeycardHttpTransport transport = KeycardHttpTransport.create();
        private Duration fetchTimeout = KeycardHttpTransport.DEFAULT_TIMEOUT;
        private Clock clock = Clock.systemUTC();

        private Builder(URI zoneUrl) {
            this.zoneUrl = Objects.requireNonNull(zoneUrl, "zoneUrl");
        }

        /**
         * The application credential that authenticates token exchanges and opt-in introspection. Without one, grants
         * record a configuration error per resource.
         *
         * @param credential the credential; a multi-zone {@link ClientSecret} makes the provider
         *     multi-zone
         * @return this builder
         */
        public Builder credential(Credential credential) {
            this.credential = Objects.requireNonNull(credential, "credential");
            return this;
        }

        /**
         * Enables an uncached status check for locally verified bearer tokens. The credential must
         * authenticate the Application that owns the protected Resource.
         *
         * @param enabled whether to introspect; defaults to {@code false}
         * @return this builder
         */
        public Builder introspect(boolean enabled) {
            this.introspect = enabled;
            return this;
        }

        /**
         * Audiences enforced on inbound tokens, normally this server's resource identifier.
         *
         * @param audiences the accepted audiences
         * @return this builder
         * @throws ConfigurationException when no audience is supplied
         */
        public Builder audiences(String... audiences) {
            if (audiences.length == 0) {
                throw new ConfigurationException("audiences must not be empty");
            }
            this.audiences = audiences.clone();
            return this;
        }

        /**
         * Allowed inbound JWT signing algorithms. Defaults to {@code RS256}.
         *
         * @param algorithms the accepted signature algorithms
         * @return this builder
         */
        public Builder algorithms(String... algorithms) {
            this.algorithms = algorithms.clone();
            return this;
        }

        /**
         * Binds verification and discovery to one exact HTTP(S) URL or URN.
         *
         * @param identifier the resource identifier, preserved verbatim
         * @return this builder
         */
        public Builder resourceIdentifier(String identifier) {
            binding.identifier(identifier);
            return this;
        }

        /**
         * Binds each zone ID to an exact resource identifier. The builder's URL is the base
         * issuer used to derive the trusted zone issuers.
         *
         * @param identifiers the resource identifier of each configured zone
         * @return this builder
         */
        public Builder resourceIdentifiersByZone(Map<String, String> identifiers) {
            binding.identifiersByZone(identifiers);
            return this;
        }

        /**
         * Enables list-based verification, with discovery only for a shared zone identifier.
         *
         * @param enabled whether to use the audience list explicitly
         * @return this builder
         */
        public Builder multiResource(boolean enabled) {
            binding.multiResource(enabled);
            return this;
        }

        /**
         * Skips audience checking while retaining all other verification and disabling discovery.
         *
         * @param enabled whether to skip the audience check
         * @return this builder
         */
        public Builder allowAnyAudience(boolean enabled) {
            binding.allowAnyAudience(enabled);
            return this;
        }

        /**
         * The transport for discovery, JWKS and token requests.
         *
         * @param transport the transport
         * @return this builder
         */
        public Builder transport(KeycardHttpTransport transport) {
            this.transport = Objects.requireNonNull(transport, "transport");
            return this;
        }

        /**
         * Sends requests through this JDK client. The client must use
         * {@link HttpClient.Redirect#NEVER}.
         *
         * @param client the client
         * @return this builder
         * @throws ai.keycard.oauth.ConfigurationException if the client follows redirects
         */
        public Builder httpClient(HttpClient client) {
            return transport(KeycardHttpTransport.of(client));
        }

        /**
         * The bound on each outbound request.
         *
         * @param fetchTimeout the timeout; defaults to {@link KeycardHttpTransport#DEFAULT_TIMEOUT}
         * @return this builder
         */
        public Builder fetchTimeout(Duration fetchTimeout) {
            this.fetchTimeout = Objects.requireNonNull(fetchTimeout, "fetchTimeout");
            return this;
        }

        /**
         * The clock for token expiry and cache lifetimes.
         *
         * @param clock the clock
         * @return this builder
         */
        public Builder clock(Clock clock) {
            this.clock = Objects.requireNonNull(clock, "clock");
            return this;
        }

        /**
         * Builds the provider.
         *
         * @return the provider
         */
        public AuthProvider build() {
            return new AuthProvider(this);
        }
    }
}
