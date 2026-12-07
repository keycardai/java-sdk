package ai.keycard.oauth;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * A token endpoint's successful response, the shape every grant returns.
 *
 * @param accessToken the issued token
 * @param tokenType the token type, {@code Bearer} when the server omits it
 * @param expiresIn the token's lifetime, or {@code null} when the server didn't say
 * @param scope the granted scopes, parsed from the space-separated wire value; {@code null}
 *     when omitted on refresh, empty when omitted on other grants
 * @param issuedTokenType the issued token's type (RFC 8693), or {@code null}
 * @param refreshToken a refresh token, or {@code null}
 * @param idToken an OpenID Connect ID token, or {@code null}
 * @param raw the complete response document, including {@code user_id}, {@code username} and
 *     {@code method}. Store {@code raw} with a cached token. Placement reads {@code user_id},
 *     {@code username} and {@code method} from it.
 */
public record TokenResponse(
        String accessToken,
        String tokenType,
        @Nullable Duration expiresIn,
        @Nullable List<String> scope,
        @Nullable String issuedTokenType,
        @Nullable String refreshToken,
        @Nullable String idToken,
        Map<String, Object> raw) {

    /**
     * Freezes the scope list and the raw document, including the objects and arrays inside it.
     *
     * @param accessToken the issued token
     * @param tokenType the token type
     * @param expiresIn the lifetime, or {@code null}
     * @param scope the granted scopes, or {@code null} when unset
     * @param issuedTokenType the issued token's type, or {@code null}
     * @param refreshToken the refresh token, or {@code null}
     * @param idToken the ID token, or {@code null}
     * @param raw the complete response
     */
    public TokenResponse {
        Objects.requireNonNull(accessToken, "accessToken");
        Objects.requireNonNull(tokenType, "tokenType");
        Objects.requireNonNull(raw, "raw");
        if (scope != null) {
            scope = List.copyOf(scope);
        }
        raw = freeze(raw);
    }

    /**
     * The user ID of a {@code Basic} credential, read from {@code raw}.
     *
     * @return {@code user_id}, or {@code null} when it is absent or not a string
     */
    public @Nullable String userId() {
        return raw.get("user_id") instanceof String value ? value : null;
    }

    /**
     * The username of a {@code Keycard-Password} credential, read from {@code raw}.
     *
     * @return {@code username}, or {@code null} when it is absent or not a string
     */
    public @Nullable String username() {
        return raw.get("username") instanceof String value ? value : null;
    }

    /**
     * Where to send a {@code Keycard-API-Key} or {@code Keycard-Password} credential, read from
     * {@code raw} as received. {@link TokenPresentation#of(TokenResponse)} checks it.
     *
     * @return {@code method}, or {@code null} when it is absent or not a JSON object
     */
    @SuppressWarnings("unchecked")
    public @Nullable Map<String, Object> method() {
        return raw.get("method") instanceof Map<?, ?> value ? (Map<String, Object>) value : null;
    }

    /**
     * Never prints the access, refresh or ID token, the user ID or the username.
     *
     * @return the response without its secrets
     */
    @Override
    public String toString() {
        return "TokenResponse[tokenType=" + tokenType + ", expiresIn=" + expiresIn + ", scope=" + scope
                + ", issuedTokenType=" + issuedTokenType + ", refreshToken="
                + (refreshToken == null ? "absent" : "present")
                + ", idToken=" + (idToken == null ? "absent" : "present") + ", method=" + method() + "]";
    }

    @SuppressWarnings("unchecked")
    private static <T> T freeze(T value) {
        if (value instanceof Map<?, ?> map) {
            Map<Object, Object> copy = new LinkedHashMap<>();
            map.forEach((k, v) -> copy.put(k, freeze(v)));
            return (T) Collections.unmodifiableMap(copy);
        }
        if (value instanceof List<?> list) {
            List<Object> copy = new ArrayList<>(list.size());
            list.forEach(v -> copy.add(freeze(v)));
            return (T) Collections.unmodifiableList(copy);
        }
        return value;
    }
}
