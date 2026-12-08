package ai.keycard.oauth;

import ai.keycard.oauth.CredentialPlacementException.Reason;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Predicate;
import org.jspecify.annotations.Nullable;

/**
 * The headers, query parameters and cookies that send a token to its resource
 * (credential-placement.md). {@link #of(TokenResponse)} builds one from {@code token_type} and
 * {@code method}, or refuses the token.
 *
 * <p>A presentation does not check redirects. Prefer {@link AccessContext#httpClient()}, which
 * sends each token only to its resource. If you send these fields yourself, check every redirect
 * hop with {@link #defaultAllowRedirect(URI, URI)} or a stricter rule, and do not send the
 * credential to a hop that fails.
 *
 * @param headers header fields by name. Names compare without regard to ASCII case. A {@code
 *     scheme} method becomes the {@code Authorization} header.
 * @param query query parameters by name, in the case the response gave
 * @param cookies cookies by name, in the case the response gave
 */
public record TokenPresentation(Map<String, String> headers, Map<String, String> query, Map<String, String> cookies) {

    static final String BEARER = "Bearer";
    static final String BASIC = "Basic";
    static final String KEYCARD_API_KEY = "Keycard-API-Key";
    static final String KEYCARD_PASSWORD = "Keycard-Password";

    private static final Set<String> REFUSED_HEADERS = Set.of(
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

    private static final Set<String> API_KEY_MEMBERS = Set.of("in", "name", "scheme_parameter");
    private static final Set<String> PASSWORD_ENTRY_MEMBERS = Set.of("in", "name");

    /**
     * Freezes the maps. Header names compare without regard to ASCII case.
     *
     * @param headers header fields by name
     * @param query query parameters by name
     * @param cookies cookies by name
     */
    public TokenPresentation {
        Map<String, String> h = new TreeMap<>(Ascii.CASE_INSENSITIVE_ORDER);
        h.putAll(headers);
        headers = Collections.unmodifiableMap(h);
        query = Collections.unmodifiableMap(new LinkedHashMap<>(query));
        cookies = Collections.unmodifiableMap(new LinkedHashMap<>(cookies));
    }

    /**
     * Places a token with {@link #defaultAllowHeader(String)}.
     *
     * @param token the token response
     * @return the fields to send
     * @throws CredentialPlacementException when the token type is unknown, {@code method} breaks a
     *     rule, or a secret cannot be sent where {@code method} puts it
     */
    public static TokenPresentation of(TokenResponse token) {
        return of(token, TokenPresentation::defaultAllowHeader);
    }

    /**
     * Places a token. Does not make a request.
     *
     * @param token the token response
     * @param allowHeader decides whether {@code method} may put a value in a header. It is called
     *     for each {@code header} entry after the name passes the RFC 9110 token check. Returning
     *     {@code true} does not skip that check.
     * @return the fields to send
     * @throws CredentialPlacementException when the token type is unknown, {@code method} breaks a
     *     rule, or a secret cannot be sent where {@code method} puts it
     */
    public static TokenPresentation of(TokenResponse token, Predicate<String> allowHeader) {
        Objects.requireNonNull(token, "token");
        Objects.requireNonNull(allowHeader, "allowHeader");
        String type = token.tokenType();
        Builder out = new Builder();
        if (type.isEmpty() || Ascii.equalsIgnoreCase(type, BEARER)) {
            String accessToken = requireSecret(BEARER, "access_token", token.accessToken());
            requireHeaderValue(BEARER, accessToken, "access_token");
            out.header("Authorization", "Bearer " + accessToken);
        } else if (Ascii.equalsIgnoreCase(type, BASIC)) {
            String userId = token.userId();
            if (userId == null) {
                throw credential(BASIC, "user_id is missing or is not a string");
            }
            if (userId.indexOf(':') >= 0) {
                throw credential(BASIC, "user_id has a colon (RFC 7617 §2)");
            }
            String accessToken = requireSecret(BASIC, "access_token", token.accessToken());
            byte[] pair = (userId + ":" + accessToken).getBytes(StandardCharsets.UTF_8);
            out.header("Authorization", "Basic " + Base64.getEncoder().encodeToString(pair));
        } else if (Ascii.equalsIgnoreCase(type, KEYCARD_API_KEY)) {
            placeApiKey(token, allowHeader, out);
        } else if (Ascii.equalsIgnoreCase(type, KEYCARD_PASSWORD)) {
            placePassword(token, allowHeader, out);
        } else {
            throw new CredentialPlacementException(
                    Reason.UNSUPPORTED_TOKEN_TYPE,
                    type,
                    "the token type is not Bearer, Basic, " + KEYCARD_API_KEY + " or " + KEYCARD_PASSWORD);
        }
        return new TokenPresentation(out.headers, out.query, out.cookies);
    }

    /**
     * The default {@code allow_header}. Returns {@code false} for {@code Connection}, {@code
     * Proxy-Connection}, {@code Keep-Alive}, {@code TE}, {@code Trailer}, {@code
     * Transfer-Encoding}, {@code Upgrade}, {@code Proxy-Authenticate}, {@code
     * Proxy-Authorization}, {@code Content-Length}, {@code Content-Type}, {@code
     * Content-Encoding}, {@code Expect}, {@code Host}, {@code Forwarded} and {@code Cookie}, and for
     * any name that starts with {@code X-Forwarded-} or {@code Sec-}, compared without regard to
     * ASCII case. Returns {@code true} for every other name, {@code Authorization} included. Call
     * it from a stricter rule to keep refusing these.
     *
     * @param name the header name
     * @return whether {@code method} may put a value in that header
     */
    public static boolean defaultAllowHeader(String name) {
        String lower = Ascii.toLowerCase(name);
        return !REFUSED_HEADERS.contains(lower) && !lower.startsWith("x-forwarded-") && !lower.startsWith("sec-");
    }

    /**
     * The default {@code allow_redirect}: {@code true} when both URLs have the same scheme, host
     * and port. A port equal to the scheme's default matches an absent port.
     *
     * @param from the URL that answered with the redirect
     * @param to the URL of the next hop
     * @return whether a request with the credential may follow the redirect
     */
    public static boolean defaultAllowRedirect(URI from, URI to) {
        String origin = RequestUris.origin(from);
        return origin != null && origin.equals(RequestUris.origin(to));
    }

    /**
     * Lists the field names without their values.
     *
     * @return a description without secrets
     */
    @Override
    public String toString() {
        return "TokenPresentation[headers=" + headers.keySet() + ", query=" + query.keySet() + ", cookies="
                + cookies.keySet() + "]";
    }

    private static void placeApiKey(TokenResponse token, Predicate<String> allowHeader, Builder out) {
        String type = KEYCARD_API_KEY;
        Map<String, Object> method = requireMethod(token, type);
        requireMembers(type, "method", method, API_KEY_MEMBERS);
        String in = requireString(type, "method", method, "in");
        String name = requireString(type, "method", method, "name");
        boolean hasSchemeParameter = method.containsKey("scheme_parameter");
        if (hasSchemeParameter && !in.equals("scheme")) {
            throw method(type, "scheme_parameter is set and in is not scheme");
        }
        switch (in) {
            case "header" -> requireHeaderName(type, name, allowHeader);
            case "query" -> requireQueryName(type, name);
            case "cookie" -> requireToken(type, "cookie name", name);
            case "scheme" -> {
                requireToken(type, "scheme name", name);
                if (hasSchemeParameter
                        && !(method.get("scheme_parameter") instanceof String parameter && isToken(parameter))) {
                    throw method(type, "scheme_parameter is not an RFC 9110 token");
                }
            }
            default -> throw method(type, "in " + quoted(in) + " is not header, query, cookie or scheme");
        }
        String key = requireSecret(type, "access_token", token.accessToken());
        switch (in) {
            case "header" -> {
                requireHeaderValue(type, key, "the key");
                out.header(name, key);
            }
            case "query" -> out.query.put(name, key);
            case "cookie" -> {
                requireCookieValue(type, key);
                out.cookies.put(name, key);
            }
            default -> {
                requireHeaderValue(type, key, "the key");
                String value = hasSchemeParameter ? method.get("scheme_parameter") + "=" + key : key;
                out.header("Authorization", name + " " + value);
            }
        }
    }

    private static void placePassword(TokenResponse token, Predicate<String> allowHeader, Builder out) {
        String type = KEYCARD_PASSWORD;
        Map<String, Object> method = requireMethod(token, type);
        if (!method.keySet().equals(Set.of("username", "password"))) {
            throw method(type, "method does not have exactly the members username and password");
        }
        PasswordEntry usernameEntry = requireEntry(method, "username", allowHeader);
        PasswordEntry passwordEntry = requireEntry(method, "password", allowHeader);
        if (usernameEntry.in.equals(passwordEntry.in)
                && Ascii.equalsIgnoreCase(usernameEntry.name, passwordEntry.name)) {
            throw method(type, "method.username and method.password have the same in and name");
        }
        String username = requireSecret(type, "username", token.username());
        String password = requireSecret(type, "access_token", token.accessToken());
        usernameEntry.place(out, username, "the username");
        passwordEntry.place(out, password, "the password");
    }

    private record PasswordEntry(String in, String name) {
        void place(Builder out, String value, String what) {
            if (in.equals("header")) {
                requireHeaderValue(KEYCARD_PASSWORD, value, what);
                out.header(name, value);
            } else {
                out.query.put(name, value);
            }
        }
    }

    private static PasswordEntry requireEntry(
            Map<String, Object> method, String member, Predicate<String> allowHeader) {
        String type = KEYCARD_PASSWORD;
        String where = "method." + member;
        if (!(method.get(member) instanceof Map<?, ?> value)) {
            throw method(type, where + " is not an object");
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> entry = (Map<String, Object>) value;
        requireMembers(type, where, entry, PASSWORD_ENTRY_MEMBERS);
        String in = requireString(type, where, entry, "in");
        String name = requireString(type, where, entry, "name");
        switch (in) {
            case "header" -> requireHeaderName(type, name, allowHeader);
            case "query" -> requireQueryName(type, name);
            default -> throw method(type, where + ".in " + quoted(in) + " is not header or query");
        }
        return new PasswordEntry(in, name);
    }

    private static Map<String, Object> requireMethod(TokenResponse token, String type) {
        Map<String, Object> method = token.method();
        if (method == null) {
            throw method(type, "method is missing or is not an object");
        }
        return method;
    }

    private static void requireMembers(String type, String where, Map<String, Object> object, Set<String> allowed) {
        for (String member : object.keySet()) {
            if (!allowed.contains(member)) {
                throw method(type, where + " has a member " + quoted(member) + " that the token type does not define");
            }
        }
    }

    private static void requireToken(String type, String what, String name) {
        if (!isToken(name)) {
            throw method(type, what + " " + quoted(name) + " is not an RFC 9110 token");
        }
    }

    private static String requireString(String type, String where, Map<String, Object> object, String member) {
        if (!(object.get(member) instanceof String value)) {
            throw method(type, where + "." + member + " is missing or is not a string");
        }
        return value;
    }

    /**
     * Returns a secret member of the token response, or refuses one that is absent, empty or not a
     * string. {@code Basic} allows an empty {@code user_id}, so it does not use this check.
     */
    private static String requireSecret(String type, String member, @Nullable String value) {
        if (value == null || value.isEmpty()) {
            throw credential(type, member + " is missing, empty or not a string");
        }
        return value;
    }

    private static void requireHeaderName(String type, String name, Predicate<String> allowHeader) {
        requireToken(type, "header name", name);
        if (!allowHeader.test(name)) {
            throw method(type, "header " + name + " is not allowed");
        }
    }

    private static void requireQueryName(String type, String name) {
        if (name.isEmpty()) {
            throw method(type, "query parameter name is empty");
        }
    }

    /**
     * A header field value holds visible ASCII, spaces and tabs, and receivers strip spaces and
     * tabs at either end (RFC 9110 §5.5).
     */
    private static void requireHeaderValue(String type, String value, String what) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (!(c == ' ' || c == '\t' || (c >= 0x21 && c <= 0x7E))) {
                throw credential(type, what + " has a character a header cannot hold");
            }
        }
        if (!value.isEmpty() && (isBlank(value.charAt(0)) || isBlank(value.charAt(value.length() - 1)))) {
            throw credential(type, what + " starts or ends with a space or a tab");
        }
    }

    /** {@code cookie-octet} (RFC 6265 §4.1.1). */
    private static void requireCookieValue(String type, String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            boolean octet = c == 0x21
                    || (c >= 0x23 && c <= 0x2B)
                    || (c >= 0x2D && c <= 0x3A)
                    || (c >= 0x3C && c <= 0x5B)
                    || (c >= 0x5D && c <= 0x7E);
            if (!octet) {
                throw credential(type, "the key has a character a cookie value cannot hold");
            }
        }
    }

    /** {@code token} (RFC 9110 §5.6.2). */
    static boolean isToken(String s) {
        if (s.isEmpty()) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean tchar = (c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')
                    || "!#$%&'*+-.^_`|~".indexOf(c) >= 0;
            if (!tchar) {
                return false;
            }
        }
        return true;
    }

    private static boolean isBlank(char c) {
        return c == ' ' || c == '\t';
    }

    private static String quoted(String s) {
        return CredentialPlacementException.quoted(s);
    }

    private static CredentialPlacementException method(String type, String message) {
        return new CredentialPlacementException(Reason.INVALID_METHOD, type, message);
    }

    private static CredentialPlacementException credential(String type, String message) {
        return new CredentialPlacementException(Reason.INVALID_CREDENTIAL, type, message);
    }

    private static final class Builder {
        final Map<String, String> headers = new TreeMap<>(Ascii.CASE_INSENSITIVE_ORDER);
        final Map<String, String> query = new LinkedHashMap<>();
        final Map<String, String> cookies = new LinkedHashMap<>();

        void header(String name, String value) {
            headers.put(name, value);
        }
    }
}
