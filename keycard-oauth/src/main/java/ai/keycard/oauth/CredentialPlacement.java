package ai.keycard.oauth;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.BiPredicate;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;

/** Validates and places issued credentials on an origin-bound HTTP transport. */
public final class CredentialPlacement {
    private static final Pattern TOKEN = Pattern.compile("[!#$%&'*+.^_\\x60|~0-9a-zA-Z-]+");
    private static final Pattern HEADER = Pattern.compile("[\\x21-\\x7E](?:[\\x20-\\x7E\\t]*[\\x21-\\x7E])?");
    private static final Pattern COOKIE = Pattern.compile("[\\x21\\x23-\\x2b\\x2d-\\x3a\\x3c-\\x5b\\x5d-\\x7e]+");
    private static final Set<String> BLOCKED = Set.of(
            "connection",
            "proxy-connection",
            "keep-alive",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
            "proxy-authenticate",
            "proxy-authorization",
            "content-length",
            "content-type",
            "content-encoding",
            "expect",
            "host",
            "forwarded",
            "cookie");

    private CredentialPlacement() {}

    /**
     * A field to send. Its printed form omits the value.
     * @param in the placement location: header, query, or cookie
     * @param name the field name
     * @param value the secret to send
     */
    public record Field(String in, String name, String value) {
        @Override
        public String toString() {
            return "Field[in=" + in + ", name=" + name + "]";
        }
    }

    /**
     * The default header policy for explicit header methods.
     * @param name the HTTP header name
     * @return whether the header is allowed
     */
    public static boolean defaultAllowHeader(String name) {
        String lower = lower(name);
        return !BLOCKED.contains(lower) && !lower.startsWith("x-forwarded-") && !lower.startsWith("sec-");
    }

    /**
     * The default redirect policy compares scheme, host, and effective port.
     * @param from the responding URL
     * @param to the hop URL
     * @return whether both URLs share an origin
     */
    public static boolean defaultAllowRedirect(URI from, URI to) {
        return CredentialTransport.sameOrigin(from, to);
    }

    /**
     * Validates a token and returns its fields without sending a request.
     * @param response the issued token
     * @return the immutable placement fields
     */
    public static List<Field> placeCredential(TokenResponse response) {
        return placeCredential(response, CredentialPlacement::defaultAllowHeader);
    }

    /**
     * Validates a token with a caller-supplied header policy.
     * @param response the issued token
     * @param allowHeader whether to allow a syntactically valid header name
     * @return the immutable placement fields
     */
    public static List<Field> placeCredential(TokenResponse response, Predicate<String> allowHeader) {
        String type = tokenType(response);
        String secret = response.accessToken();
        if (secret.isEmpty()) {
            throw fail("invalid_credential", type, "access token is empty");
        }
        return switch (type) {
            case "Bearer" -> List.of(authorization("Bearer " + headerValue(secret, type)));
            case "Basic" -> List.of(basic(response.userId(), secret));
            case "Keycard-API-Key" -> List.of(methodField(response.method(), secret, type, allowHeader));
            default -> password(response, allowHeader);
        };
    }

    /**
     * Wraps a transport with default placement and redirect policies.
     * @param response the issued token
     * @param transport the transport, with automatic redirects disabled
     * @param origin the HTTPS or loopback HTTP resource URL
     * @return an origin-bound transport
     */
    public static KeycardHttpTransport applyCredential(
            TokenResponse response, KeycardHttpTransport transport, URI origin) {
        return applyCredential(
                response,
                transport,
                origin,
                CredentialPlacement::defaultAllowHeader,
                CredentialPlacement::defaultAllowRedirect);
    }

    /**
     * Wraps a transport with caller-supplied policies. The resource credential is only placed on its bound origin.
     * @param response the issued token
     * @param transport the transport, with automatic redirects disabled
     * @param origin the HTTPS or loopback HTTP resource URL
     * @param allowHeader whether to allow a syntactically valid header name
     * @param allowRedirect whether to follow a hop
     * @return an origin-bound transport
     */
    public static KeycardHttpTransport applyCredential(
            TokenResponse response,
            KeycardHttpTransport transport,
            URI origin,
            Predicate<String> allowHeader,
            BiPredicate<URI, URI> allowRedirect) {
        List<Field> fields = placeCredential(response, allowHeader);
        String type = tokenType(response);
        if (!CredentialTransport.validOrigin(origin)) {
            throw fail("invalid_origin", type, "origin must be HTTPS or loopback HTTP");
        }
        transport.requireRedirectsDisabled();
        return new CredentialTransport(transport, fields, origin, type, allowRedirect);
    }

    private static String tokenType(TokenResponse response) {
        String wire = response.tokenType();
        return switch (lower(wire)) {
            case "", "bearer" -> "Bearer";
            case "basic" -> "Basic";
            case "keycard-api-key" -> "Keycard-API-Key";
            case "keycard-password" -> "Keycard-Password";
            default -> {
                boolean safe = wire.length() <= 80
                        && wire.chars().allMatch(c -> c >= 32 && c <= 126)
                        && !containsSecret(wire, response.accessToken())
                        && !containsSecret(wire, response.userId())
                        && !containsSecret(wire, response.username());
                throw fail("unsupported_token_type", safe ? wire : "Token", "unsupported token type");
            }
        };
    }

    private static boolean containsSecret(String text, @Nullable Object secret) {
        return secret instanceof String value && !value.isEmpty() && text.contains(value);
    }

    private static Field basic(@Nullable Object userId, String secret) {
        if (!(userId instanceof String user) || user.contains(":")) {
            throw fail("invalid_credential", "Basic", "user ID is missing or contains a colon");
        }
        String encoded = Base64.getEncoder().encodeToString((user + ":" + secret).getBytes(StandardCharsets.UTF_8));
        return authorization("Basic " + encoded);
    }

    private static List<Field> password(TokenResponse response, Predicate<String> allowHeader) {
        String type = "Keycard-Password";
        if (!(response.method() instanceof Map<?, ?> method)
                || !method.keySet().equals(Set.of("username", "password"))) {
            throw fail("invalid_method", type, "method needs username and password entries");
        }
        if (!(response.username() instanceof String username) || username.isEmpty()) {
            throw fail("invalid_credential", type, "username is missing or empty");
        }
        Field user = methodField(method.get("username"), username, type, allowHeader);
        Field password = methodField(method.get("password"), response.accessToken(), type, allowHeader);
        if (user.in().equals(password.in()) && user.name().equalsIgnoreCase(password.name())) {
            throw fail("invalid_method", type, "method entries target the same field");
        }
        return List.of(user, password);
    }

    private static Field methodField(@Nullable Object input, String value, String type, Predicate<String> allowHeader) {
        boolean key = type.equals("Keycard-API-Key");
        if (!(input instanceof Map<?, ?> method)
                || !(method.get("in") instanceof String location)
                || !(method.get("name") instanceof String name)
                || name.isEmpty()) {
            throw fail("invalid_method", type, "method needs a location and nonempty name");
        }
        boolean parameter = method.containsKey("scheme_parameter");
        if (method.size() != (parameter ? 3 : 2) || (parameter && !(key && location.equals("scheme")))) {
            throw fail("invalid_method", type, "method has unexpected members");
        }
        if (!location.equals("query") && !TOKEN.matcher(name).matches()) {
            throw fail("invalid_method", type, "method name is not an HTTP token");
        }
        return switch (location) {
            case "query" -> new Field("query", name, value);
            case "header" -> {
                if (!allowHeader.test(name)) {
                    throw fail("invalid_method", type, "header is not allowed");
                }
                yield new Field("header", name, headerValue(value, type));
            }
            case "cookie" -> {
                requireApiKey(key, type);
                if (!COOKIE.matcher(value).matches()) {
                    throw fail("invalid_credential", type, "invalid cookie value");
                }
                yield new Field("cookie", name, value);
            }
            case "scheme" -> {
                requireApiKey(key, type);
                String prefix = "";
                if (parameter) {
                    if (!(method.get("scheme_parameter") instanceof String token)
                            || !TOKEN.matcher(token).matches()) {
                        throw fail("invalid_method", type, "scheme_parameter is not an HTTP token");
                    }
                    prefix = token + "=";
                }
                yield authorization(name + " " + prefix + headerValue(value, type));
            }
            default -> throw fail("invalid_method", type, "method location is not supported");
        };
    }

    private static void requireApiKey(boolean key, String type) {
        if (!key) {
            throw fail("invalid_method", type, "method location is not supported");
        }
    }

    private static String headerValue(String value, String type) {
        if (!HEADER.matcher(value).matches()) {
            throw fail("invalid_credential", type, "invalid header value");
        }
        return value;
    }

    private static Field authorization(String value) {
        return new Field("header", "Authorization", value);
    }

    static String lower(String text) {
        return text.toLowerCase(Locale.ROOT);
    }

    static CredentialPlacementException fail(String reason, String type, String rule) {
        return new CredentialPlacementException(reason, type + ": " + rule);
    }
}
