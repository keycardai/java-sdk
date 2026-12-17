package ai.keycard.oauth;

import com.nimbusds.jose.util.JSONObjectUtils;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.time.format.DateTimeParseException;
import java.time.format.ResolverStyle;
import java.time.temporal.ChronoField;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * Obtains resource tokens from the Keycard agent running on the same machine: the per-session
 * server {@code keycard run} starts for its child process, or the {@code keycard agent} daemon. The
 * agent brokers each token with the developer's own zone session and asks a human to approve each
 * new request, so the application holds no client credential.
 *
 * <p>The source keeps no token cache; the agent caches. Every {@link #resourceToken} call sends
 * one {@code IssueToken} request. Building a source does no I/O: the socket is resolved, and its
 * errors surface, on each call. Instances are thread-safe.
 *
 * <pre>{@code
 * AgentTokenSource source = AgentTokenSource.builder().workload("incident-digest").build();
 * TokenResponse token = source.resourceToken("https://api.github.com", List.of("repo"));
 * }</pre>
 *
 * <p>The socket is the first of: {@link Builder#socket(Path)}; {@value #SOCKET_VARIABLE}, which
 * {@code keycard run} sets for its child; the daemon's default, {@code <agent_dir>/agent.sock},
 * resolved from the environment the way the Keycard CLI resolves it. The variables are read from
 * {@link Builder#environment(Map)}, which defaults to {@link System#getenv()}; this is one of the
 * SDK's sanctioned environment reads. A resolved path is trusted as configured: pass the socket
 * explicitly when its directory may be shared with other users.
 */
public final class AgentTokenSource implements ResourceTokenSource {

    /** The variable {@code keycard run} sets on its child process to the per-session server's socket. */
    public static final String SOCKET_VARIABLE = "KEYCARD_SOCKET";

    /**
     * The agent's Connect procedure. Connect addresses a procedure by URL path, and the agent
     * offers no alias for an older one, so this path is the wire contract. The host is a
     * placeholder the agent does not interpret.
     */
    private static final URI ISSUE_TOKEN_URI =
            URI.create("http://keycard-agent/keycard.agent.v1.AgentService/IssueToken");

    /**
     * The bound on the exchange: about 292 years, so none in practice, since a request can wait on
     * a human. {@link TransportRequest} requires a positive timeout, and a larger {@link Duration}
     * overflows a transport that converts it with {@link Duration#toNanos()}, as {@link
     * JdkHttpTransport} does.
     */
    private static final Duration NO_TIMEOUT = Duration.ofNanos(Long.MAX_VALUE);

    /** RFC 3339 {@code date-time}: seconds required, zero to nine fractional digits, {@code T} and {@code Z} in either case. */
    private static final DateTimeFormatter RFC_3339 = new DateTimeFormatterBuilder()
            .parseCaseInsensitive()
            .appendValue(ChronoField.YEAR, 4)
            .appendLiteral('-')
            .appendValue(ChronoField.MONTH_OF_YEAR, 2)
            .appendLiteral('-')
            .appendValue(ChronoField.DAY_OF_MONTH, 2)
            .appendLiteral('T')
            .appendValue(ChronoField.HOUR_OF_DAY, 2)
            .appendLiteral(':')
            .appendValue(ChronoField.MINUTE_OF_HOUR, 2)
            .appendLiteral(':')
            .appendValue(ChronoField.SECOND_OF_MINUTE, 2)
            .optionalStart()
            .appendFraction(ChronoField.NANO_OF_SECOND, 1, 9, true)
            .optionalEnd()
            .appendOffset("+HH:MM", "Z")
            .toFormatter(Locale.ROOT)
            .withResolverStyle(ResolverStyle.STRICT);

    private final @Nullable Path socket;
    private final Map<String, String> environment;
    private final String workload;
    private final String appId;
    private final String org;
    private final String zone;
    private final Clock clock;
    private final @Nullable KeycardHttpTransport transport;

    private AgentTokenSource(Builder builder) {
        this.socket = builder.socket;
        this.environment = builder.environment;
        this.workload = builder.workload;
        this.appId = builder.appId;
        this.org = builder.org;
        this.zone = builder.zone;
        this.clock = builder.clock;
        this.transport = builder.transport;
    }

    /**
     * A builder for a source with no options set.
     *
     * @return a new builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Asks the agent for a token for {@code resource} carrying {@code scopes}, both sent exactly as
     * given. Sets no timeout: the first request for an approval waits for as long as the human
     * takes to answer the prompt, so interrupt the thread to stop waiting.
     *
     * <p>A {@code null} {@link TokenResponse#expiresIn()} means the token does not expire. {@link
     * TokenResponse#scope()} is the grant the agent reported, or {@code null} when it reported none.
     *
     * @param resource the resource indicator
     * @param scopes the scopes to request; may be empty
     * @return the token, with token type {@code Bearer}
     * @throws InterruptedException when the calling thread is interrupted; nothing is sent after it
     * @throws ConfigurationException for an empty resource, a resource or scope that is not
     *     well-formed UTF-16, or a socket that cannot be resolved
     * @throws AgentException when the agent refuses; see its predicates
     * @throws HttpStatusException for a non-200 response that is not a Connect error
     * @throws AgentResponseException for a 200 response that cannot be used
     * @throws NetworkException when the socket cannot be reached or the connection fails, naming
     *     the socket and how it was chosen
     */
    @Override
    public TokenResponse resourceToken(String resource, List<String> scopes) throws InterruptedException {
        Objects.requireNonNull(resource, "resource");
        Objects.requireNonNull(scopes, "scopes");
        if (resource.isEmpty()) {
            throw new ConfigurationException("keycard agent: resource is required");
        }
        requireWellFormed(resource, "resource");
        for (String scope : scopes) {
            requireWellFormed(Objects.requireNonNull(scope, "scope"), "scope");
        }
        if (Thread.interrupted()) {
            throw new InterruptedException("keycard agent: interrupted before the request was sent");
        }

        ResolvedSocket resolved = resolveSocket();
        KeycardHttpTransport sender = transport != null ? transport : new AgentSocketTransport(resolved.path());

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("resource", resource);
        body.put("scopes", new ArrayList<>(scopes));
        body.put("workload", workload);
        if (!appId.isEmpty()) {
            body.put("appId", appId);
        }
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Content-Type", "application/json");
        headers.put("Connect-Protocol-Version", "1");
        headers.put("Accept-Encoding", "identity");
        if (!org.isEmpty()) {
            headers.put("Keycard-Org", org);
        }
        if (!zone.isEmpty()) {
            headers.put("Keycard-Zone", zone);
        }
        TransportRequest request =
                new TransportRequest("POST", ISSUE_TOKEN_URI, headers, JSONObjectUtils.toJSONString(body), NO_TIMEOUT);

        TransportResponse response;
        try {
            response = sender.sendWithLimit(
                    request, KeycardHttpTransport.MAX_RESPONSE_BODY_BYTES, AgentTokenSource::requireIdentityEncoding);
        } catch (NetworkException e) {
            if (Thread.interrupted() || e.getCause() instanceof InterruptedException) {
                InterruptedException interrupted = new InterruptedException("keycard agent: request was interrupted");
                interrupted.initCause(e);
                throw interrupted;
            }
            String failure = e instanceof AgentSocketTransport.ConnectFailure
                    ? resolved.unreachable()
                    : "keycard agent: request to socket " + resolved.path() + " (" + resolved.selection() + ") failed";
            throw new NetworkException(failure + ": " + e.getMessage(), e);
        } catch (ResponseBodyTooLargeException e) {
            if (e.status() >= 200 && e.status() <= 299) {
                throw new AgentResponseException("IssueToken response is over 1 MiB", e);
            }
            throw new HttpStatusException(
                    "keycard agent: response with HTTP " + e.status() + " is not a Connect error", e.status(), "");
        }

        if (response.status() != 200) {
            throw errorFrom(response);
        }
        return tokenFrom(response, clock.instant());
    }

    private static KeycardException errorFrom(TransportResponse response) {
        String body = response.body();
        if (body.length() > AgentSocketTransport.MAX_ERROR_BODY_BYTES) {
            body = body.substring(0, AgentSocketTransport.MAX_ERROR_BODY_BYTES);
        }
        try {
            Map<String, Object> error = JSONObjectUtils.parse(body);
            if (error != null && error.get("code") instanceof String code && !code.isEmpty()) {
                String message = error.get("message") instanceof String text ? text : "";
                return new AgentException(code, message);
            }
        } catch (ParseException e) {
            // Not a Connect error; reported as the HTTP status below.
        }
        return new HttpStatusException(
                "keycard agent: response with HTTP " + response.status() + " is not a Connect error",
                response.status(),
                body);
    }

    private static void requireIdentityEncoding(TransportResponse response) {
        if (response.status() == 200
                && response.headers().getOrDefault("content-encoding", List.of()).stream()
                        .anyMatch(encoding -> !encoding.equalsIgnoreCase("identity"))) {
            throw new AgentResponseException("IssueToken response has a content encoding the SDK does not decode");
        }
    }

    private static TokenResponse tokenFrom(TransportResponse response, Instant now) {
        if (response.body().getBytes(StandardCharsets.UTF_8).length > KeycardHttpTransport.MAX_RESPONSE_BODY_BYTES) {
            throw new AgentResponseException("IssueToken response is over 1 MiB");
        }
        Map<String, Object> document;
        try {
            document = JSONObjectUtils.parse(response.body());
        } catch (ParseException e) {
            throw new AgentResponseException("IssueToken response is not a JSON object", e);
        }

        if (document == null) {
            throw new AgentResponseException("IssueToken response is not a JSON object");
        }
        if (!(document.get("token") instanceof String token) || token.isEmpty()) {
            throw new AgentResponseException("IssueToken response has no token");
        }
        if (hasControlCharacter(token)) {
            throw new AgentResponseException("IssueToken response token contains a control character");
        }
        if (token.chars().anyMatch(c -> c > 0xff)) {
            throw new AgentResponseException("IssueToken response token contains a character above U+00FF");
        }

        Duration expiresIn = null;
        Object expiresAt = document.get("expiresAt");
        if (expiresAt != null) {
            if (!(expiresAt instanceof String timestamp)) {
                throw new AgentResponseException("IssueToken response expiresAt is not an RFC 3339 timestamp");
            }
            Instant expiry;
            try {
                expiry = OffsetDateTime.parse(timestamp, RFC_3339).toInstant();
            } catch (DateTimeParseException e) {
                throw new AgentResponseException("IssueToken response expiresAt is not an RFC 3339 timestamp", e);
            }
            // getSeconds floors, so a lifetime with a fraction of a second left reports the whole
            // seconds remaining.
            expiresIn =
                    Duration.ofSeconds(Math.max(0, Duration.between(now, expiry).getSeconds()));
        }

        List<String> scope = null;
        Object scopes = document.get("scopes");
        if (scopes != null) {
            if (!(scopes instanceof List<?> list)) {
                throw new AgentResponseException("IssueToken response scopes is not an array of strings");
            }
            List<String> granted = new ArrayList<>(list.size());
            for (Object element : list) {
                if (!(element instanceof String value)) {
                    throw new AgentResponseException("IssueToken response scopes is not an array of strings");
                }
                granted.add(value);
            }
            // An empty list means the grant is unknown, not that nothing was granted.
            if (!granted.isEmpty()) {
                scope = granted;
            }
        }
        return new TokenResponse(token, "Bearer", expiresIn, scope, null, null, null, document);
    }

    private ResolvedSocket resolveSocket() {
        if (socket != null) {
            return new ResolvedSocket(socket, Rule.OPTION);
        }
        String fromEnvironment = variable(SOCKET_VARIABLE);
        if (fromEnvironment != null) {
            return new ResolvedSocket(path(fromEnvironment, SOCKET_VARIABLE), Rule.ENVIRONMENT);
        }
        if (System.getProperty("os.name", "").startsWith("Windows")) {
            throw new ConfigurationException("keycard agent: " + SOCKET_VARIABLE
                    + " is not set, and the keycard agent daemon's default socket is not available on Windows; set "
                    + SOCKET_VARIABLE + " or pass a socket to the builder");
        }

        String agentDir = variable("KEYCARD_AGENT_DIR");
        Path dir;
        if (agentDir != null) {
            dir = path(agentDir, "KEYCARD_AGENT_DIR");
        } else if (variable("XDG_RUNTIME_DIR") != null) {
            dir = path(variable("XDG_RUNTIME_DIR"), "XDG_RUNTIME_DIR").resolve("keycard");
        } else {
            Path stateDir;
            if (variable("XDG_STATE_HOME") != null) {
                stateDir = path(variable("XDG_STATE_HOME"), "XDG_STATE_HOME").resolve("keycard");
            } else {
                String home = variable("KEYCARD_HOME");
                String homeVariable = "KEYCARD_HOME";
                if (home == null) {
                    home = variable("HOME");
                    homeVariable = "HOME";
                }
                if (home == null) {
                    throw new ConfigurationException("keycard agent: " + SOCKET_VARIABLE
                            + " is not set, and neither KEYCARD_HOME nor HOME is set to locate the keycard agent"
                            + " daemon's default socket; set " + SOCKET_VARIABLE + " or pass a socket to the builder");
                }
                stateDir = path(home, homeVariable).resolve(".local/state/keycard");
            }
            dir = stateDir.resolve("run");
        }
        return new ResolvedSocket(dir.resolve("agent.sock"), Rule.DEFAULT);
    }

    /** A variable's value, with an empty one treated as unset. */
    private @Nullable String variable(String name) {
        String value = environment.get(name);
        return value == null || value.isEmpty() ? null : value;
    }

    private static Path path(String value, String variable) {
        try {
            return Path.of(value);
        } catch (InvalidPathException e) {
            throw new ConfigurationException("keycard agent: " + variable + " is not a valid path", e);
        }
    }

    private static boolean hasControlCharacter(String value) {
        return value.chars().anyMatch(c -> c < 0x20 || c == 0x7f);
    }

    /** Whether every surrogate is paired, so the string encodes to UTF-8 unchanged. */
    private static boolean isWellFormed(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= value.length() || !Character.isLowSurrogate(value.charAt(i + 1))) {
                    return false;
                }
                i++;
            } else if (Character.isLowSurrogate(c)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Refuses a value JSON or UTF-8 would rewrite: encoding a lone surrogate substitutes {@code ?},
     * which would ask for a different value than the caller named.
     */
    private static void requireWellFormed(String value, String name) {
        if (!isWellFormed(value)) {
            throw new ConfigurationException("keycard agent: " + name + " is not well-formed UTF-16");
        }
    }

    /** Which socket-resolution rule chose a path, for the error raised when it cannot be reached. */
    private enum Rule {
        OPTION,
        ENVIRONMENT,
        DEFAULT
    }

    private record ResolvedSocket(Path path, Rule rule) {

        String selection() {
            return switch (rule) {
                case OPTION -> "set on the builder";
                case ENVIRONMENT -> "named by " + SOCKET_VARIABLE;
                case DEFAULT -> "the keycard agent daemon's default socket";
            };
        }

        String unreachable() {
            String hint = rule == Rule.DEFAULT
                    ? "; start the daemon with `keycard agent start`, or run this application under `keycard run`"
                    : "";
            return "keycard agent: cannot reach socket " + path + " (" + selection() + hint + ")";
        }
    }

    /** Configures an {@link AgentTokenSource}. Every option is optional. */
    public static final class Builder {

        private @Nullable Path socket;
        private Map<String, String> environment = System.getenv();
        private String workload = "";
        private String appId = "";
        private String org = "";
        private String zone = "";
        private Clock clock = Clock.systemUTC();
        private @Nullable KeycardHttpTransport transport;

        private Builder() {}

        /**
         * The agent's socket, overriding {@value #SOCKET_VARIABLE} and the daemon's default. Pass
         * it when the socket's directory may be shared with other users: the source does not check
         * who serves a resolved socket.
         *
         * @param socket the socket path; an empty path is treated as unset
         * @return this builder
         */
        public Builder socket(Path socket) {
            Objects.requireNonNull(socket, "socket");
            this.socket = socket.toString().isEmpty() ? null : socket;
            return this;
        }

        /**
         * The environment the socket is resolved from, read on every call. Defaults to {@link
         * System#getenv()}; tests pass a map, and the process environment is then never read.
         *
         * @param environment variable values by name
         * @return this builder
         */
        public Builder environment(Map<String, String> environment) {
            this.environment = Map.copyOf(Objects.requireNonNull(environment, "environment"));
            return this;
        }

        /**
         * The name shown to the human in the approval prompt. Self-declared and unauthenticated.
         *
         * @param workload the name
         * @return this builder
         * @throws ConfigurationException when the name is not well-formed UTF-16
         */
        public Builder workload(String workload) {
            requireWellFormed(Objects.requireNonNull(workload, "workload"), "workload");
            this.workload = workload;
            return this;
        }

        /**
         * The Keycard application the caller says it acts for, by the identifier set on the
         * application (such as {@code incident-digest}), not its public id. Matched exactly.
         * Self-declared and unauthenticated: the agent labels it self-asserted, and an id naming no
         * application in the zone fails with an error {@link AgentException#isApplicationNotFound}
         * matches.
         *
         * @param appId the identifier
         * @return this builder
         * @throws ConfigurationException when the identifier is not well-formed UTF-16
         */
        public Builder appId(String appId) {
            requireWellFormed(Objects.requireNonNull(appId, "appId"), "app id");
            this.appId = appId;
            return this;
        }

        /**
         * The organization id, sent as {@code Keycard-Org}. The multi-zone daemon needs it, with
         * {@link #zone(String)}; a per-session server ignores it.
         *
         * @param org the organization id
         * @return this builder
         * @throws ConfigurationException when the id contains a control character or is not
         *     well-formed UTF-16
         */
        public Builder org(String org) {
            this.org = headerValue(Objects.requireNonNull(org, "org"), "org");
            return this;
        }

        /**
         * The zone id, sent as {@code Keycard-Zone}, alongside {@link #org(String)}.
         *
         * @param zone the zone id
         * @return this builder
         * @throws ConfigurationException when the id contains a control character or is not
         *     well-formed UTF-16
         */
        public Builder zone(String zone) {
            this.zone = headerValue(Objects.requireNonNull(zone, "zone"), "zone");
            return this;
        }

        /**
         * The clock {@link TokenResponse#expiresIn()} is computed against.
         *
         * @param clock the clock; defaults to the system UTC clock
         * @return this builder
         */
        public Builder clock(Clock clock) {
            this.clock = Objects.requireNonNull(clock, "clock");
            return this;
        }

        /**
         * Replaces the connection to the agent, mainly for tests. The default dials the socket
         * each call resolves; a replacement receives every request whatever the socket, and
         * reaching the agent is up to it. Requests carry no meaningful timeout, since one can wait
         * on a human. The replacement must not follow redirects.
         *
         * @param transport the transport
         * @return this builder
         * @throws ConfigurationException if the transport follows redirects
         */
        public Builder transport(KeycardHttpTransport transport) {
            Objects.requireNonNull(transport, "transport").requireRedirectsDisabled();
            this.transport = transport;
            return this;
        }

        /**
         * Builds the source. Does no I/O and does not resolve the socket.
         *
         * @return the source
         */
        public AgentTokenSource build() {
            return new AgentTokenSource(this);
        }

        /** {@code org} and {@code zone} travel as header values, where a control character ends the header. */
        private static String headerValue(String value, String name) {
            if (hasControlCharacter(value)) {
                throw new ConfigurationException("keycard agent: " + name + " contains a control character");
            }
            requireWellFormed(value, name);
            return value;
        }
    }
}
