package ai.keycard.oauth.conformance;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import ai.keycard.oauth.ClientCredentialsClient;
import ai.keycard.oauth.ClientSecret;
import ai.keycard.oauth.CredentialPlacementException;
import ai.keycard.oauth.CredentialPlacementException.Reason;
import ai.keycard.oauth.TokenPresentation;
import ai.keycard.oauth.TokenResponse;
import ai.keycard.oauth.testing.StubZone;
import com.nimbusds.jose.util.JSONObjectUtils;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Predicate;
import java.util.stream.Stream;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

class CredentialPlacementConformanceTest {

    /** The secret in refusal rows: long enough not to occur by chance in a message. */
    private static final String SECRET = "sk-0123";

    private static final String PLAID_METHOD = "{\"username\": {\"in\": \"header\", \"name\": \"PLAID-CLIENT-ID\"},"
            + " \"password\": {\"in\": \"header\", \"name\": \"PLAID-SECRET\"}}";

    /** One placement row: the response members and the presentation expected from them. */
    record Placement(
            String row,
            String response,
            Map<String, String> headers,
            Map<String, String> query,
            Map<String, String> cookies,
            Predicate<String> allowHeader) {

        @Override
        public String toString() {
            return "row " + row;
        }
    }

    static Stream<Placement> placements() {
        Predicate<String> any = name -> true;
        Predicate<String> standard = TokenPresentation::defaultAllowHeader;
        String cookieKey = "!#$%&'()*+-./09:<=>?@AZ[]^_`az{|}~";
        return Stream.of(
                new Placement(
                        "1",
                        "{\"token_type\": \"Bearer\"}",
                        Map.of("Authorization", "Bearer t"),
                        Map.of(),
                        Map.of(),
                        standard),
                new Placement(
                        "3",
                        "{\"token_type\": \"\"}",
                        Map.of("Authorization", "Bearer t"),
                        Map.of(),
                        Map.of(),
                        standard),
                new Placement(
                        "4",
                        "{\"token_type\": \"bearer\", \"method\": {\"in\": \"header\", \"name\": \"X-API-Key\"}}",
                        Map.of("Authorization", "Bearer t"),
                        Map.of(),
                        Map.of(),
                        standard),
                new Placement(
                        "5",
                        "{\"token_type\": \"Basic\", \"user_id\": \"svc\", \"access_token\": \"pw\"}",
                        Map.of("Authorization", "Basic " + base64("svc:pw")),
                        Map.of(),
                        Map.of(),
                        standard),
                new Placement(
                        "6",
                        apiKey("{\"in\": \"header\", \"name\": \"X-API-Key\"}"),
                        Map.of("X-API-Key", "k"),
                        Map.of(),
                        Map.of(),
                        standard),
                new Placement(
                        "7",
                        apiKey("{\"in\": \"header\", \"name\": \"authorization\"}"),
                        Map.of("Authorization", "k"),
                        Map.of(),
                        Map.of(),
                        standard),
                new Placement(
                        "8",
                        apiKey("{\"in\": \"query\", \"name\": \"api_key\"}"),
                        Map.of(),
                        Map.of("api_key", "k"),
                        Map.of(),
                        standard),
                new Placement(
                        "9",
                        apiKey("{\"in\": \"cookie\", \"name\": \"X-API-KEY\"}"),
                        Map.of(),
                        Map.of(),
                        Map.of("X-API-KEY", "k"),
                        standard),
                new Placement(
                        "10",
                        apiKey("{\"in\": \"scheme\", \"name\": \"Sentry-Bearer\"}"),
                        Map.of("Authorization", "Sentry-Bearer k"),
                        Map.of(),
                        Map.of(),
                        standard),
                new Placement(
                        "11",
                        "{\"token_type\": \"Keycard-API-Key\", \"access_token\": \"u+abc123\","
                                + " \"method\": {\"in\": \"scheme\", \"name\": \"Token\", \"scheme_parameter\": \"token\"}}",
                        Map.of("Authorization", "Token token=u+abc123"),
                        Map.of(),
                        Map.of(),
                        standard),
                new Placement(
                        "12",
                        "{\"token_type\": \"keycard-api-key\", \"access_token\": \"k\","
                                + " \"method\": {\"in\": \"header\", \"name\": \"X-API-Key\"}}",
                        Map.of("X-API-Key", "k"),
                        Map.of(),
                        Map.of(),
                        standard),
                new Placement(
                        "13",
                        "{\"token_type\": \"Keycard-Password\", \"username\": \"plaid-client-id\","
                                + " \"access_token\": \"plaid-secret\", \"method\": " + PLAID_METHOD + "}",
                        Map.of("PLAID-CLIENT-ID", "plaid-client-id", "PLAID-SECRET", "plaid-secret"),
                        Map.of(),
                        Map.of(),
                        standard),
                new Placement(
                        "14",
                        password("{\"username\": {\"in\": \"query\", \"name\": \"client_id\"},"
                                + " \"password\": {\"in\": \"header\", \"name\": \"Authorization\"}}"),
                        Map.of("Authorization", "pw"),
                        Map.of("client_id", "user"),
                        Map.of(),
                        standard),
                new Placement(
                        "14a",
                        password("{\"username\": {\"in\": \"query\", \"name\": \"client_id\"},"
                                + " \"password\": {\"in\": \"query\", \"name\": \"secret\"}}"),
                        Map.of(),
                        Map.of("client_id", "user", "secret", "pw"),
                        Map.of(),
                        standard),
                new Placement(
                        "15",
                        apiKey("{\"in\": \"header\", \"name\": \"Mcp-Session-Id\"}"),
                        Map.of("Mcp-Session-Id", "k"),
                        Map.of(),
                        Map.of(),
                        standard),
                new Placement(
                        "16",
                        apiKey("{\"in\": \"header\", \"name\": \"Host\"}"),
                        Map.of("Host", "k"),
                        Map.of(),
                        Map.of(),
                        any),
                new Placement(
                        "17",
                        "{\"token_type\": \"Keycard-API-Key\", \"access_token\": " + json(cookieKey)
                                + ", \"method\": {\"in\": \"cookie\", \"name\": \"k\"}}",
                        Map.of(),
                        Map.of(),
                        Map.of("k", cookieKey),
                        standard));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("placements")
    @DisplayName("placement returns every field and nothing else")
    void placement(Placement row) {
        TokenPresentation presentation = TokenPresentation.of(token(row.response()), row.allowHeader());

        Map<String, String> headers = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        headers.putAll(row.headers());
        assertThat(presentation.headers()).isEqualTo(headers);
        assertThat(presentation.query()).containsExactlyInAnyOrderEntriesOf(row.query());
        assertThat(presentation.cookies()).containsExactlyInAnyOrderEntriesOf(row.cookies());
    }

    @Test
    @DisplayName("a response without token_type, through the token endpoint parser, is sent as Bearer")
    void aResponseWithoutTokenTypeThroughTheTokenEndpointParserIsSentAsBearer() {
        TokenResponse token;
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            zone.respond("POST", StubZone.TOKEN_PATH, 200, "{\"access_token\": \"t\"}");
            token = ClientCredentialsClient.builder(zone.issuer())
                    .credential(ClientSecret.of("cc-client", "cc-secret"))
                    .build()
                    .requestToken();
        }

        TokenPresentation presentation = TokenPresentation.of(token);

        assertThat(presentation.headers()).isEqualTo(Map.of("Authorization", "Bearer t"));
        assertThat(presentation.query()).isEmpty();
        assertThat(presentation.cookies()).isEmpty();
    }

    @Test
    @DisplayName("header names compare without regard to case")
    void headerNamesIgnoreCase() {
        TokenPresentation bearer = TokenPresentation.of(token("{\"token_type\": \"Bearer\"}"));
        TokenPresentation apiKey =
                TokenPresentation.of(token(apiKey("{\"in\": \"header\", \"name\": \"authorization\"}")));

        for (String name : List.of("Authorization", "authorization", "AUTHORIZATION")) {
            assertThat(bearer.headers()).as(name).containsEntry(name, "Bearer t");
            assertThat(apiKey.headers()).as(name).containsEntry(name, "k");
        }
        assertThat(bearer.headers()).hasSize(1);
        assertThat(apiKey.headers()).hasSize(1);
    }

    /** One refusal row: the responses, and the reason each fails with. */
    record Refusal(String row, List<String> responses, Reason reason, Predicate<String> allowHeader) {

        @Override
        public String toString() {
            return "row " + row;
        }
    }

    static Stream<Refusal> refusals() {
        Predicate<String> any = name -> true;
        Predicate<String> standard = TokenPresentation::defaultAllowHeader;
        Predicate<String> noInternal =
                name -> TokenPresentation.defaultAllowHeader(name) && !name.startsWith("X-Internal-");
        String plaid = PLAID_METHOD;
        return Stream.of(
                new Refusal("18", List.of(typed("MAC"), typed(" Bearer ")), Reason.UNSUPPORTED_TOKEN_TYPE, standard),
                new Refusal("19", List.of(typed("N_A")), Reason.UNSUPPORTED_TOKEN_TYPE, standard),
                new Refusal(
                        "20",
                        List.of("{\"token_type\": \"Keycard-API-Key\", \"access_token\": \"" + SECRET + "\"}"),
                        Reason.INVALID_METHOD,
                        standard),
                new Refusal("21", List.of(refusedApiKey("\"header\"")), Reason.INVALID_METHOD, standard),
                new Refusal(
                        "22",
                        List.of(refusedApiKey("{\"in\": \"body\", \"name\": \"k\"}")),
                        Reason.INVALID_METHOD,
                        standard),
                new Refusal(
                        "23",
                        List.of(refusedApiKey("{\"in\": \"Header\", \"name\": \"X-API-Key\"}")),
                        Reason.INVALID_METHOD,
                        standard),
                new Refusal(
                        "24",
                        List.of(refusedApiKey("{\"in\": \"header\", \"name\": \"X-API-Key\", \"location\": \"x\"}")),
                        Reason.INVALID_METHOD,
                        standard),
                new Refusal("25", List.of(refusedApiKey("{\"name\": \"X-API-Key\"}")), Reason.INVALID_METHOD, standard),
                new Refusal("26", List.of(refusedApiKey("{\"in\": \"header\"}")), Reason.INVALID_METHOD, standard),
                new Refusal(
                        "27",
                        List.of(refusedApiKey(
                                "{\"in\": \"header\", \"name\": \"X-API-Key\", \"scheme_parameter\": \"token\"}")),
                        Reason.INVALID_METHOD,
                        standard),
                new Refusal("28", List.of(header(""), header("X API")), Reason.INVALID_METHOD, standard),
                new Refusal(
                        "29",
                        Stream.of(
                                        "Host",
                                        "transfer-encoding",
                                        "X-Forwarded-For",
                                        "Sec-Fetch-Mode",
                                        "cookie",
                                        "Content-Type",
                                        "content-encoding",
                                        "Expect")
                                .map(CredentialPlacementConformanceTest::header)
                                .toList(),
                        Reason.INVALID_METHOD,
                        standard),
                new Refusal("30", List.of(header("X-Internal-User")), Reason.INVALID_METHOD, noInternal),
                new Refusal("31", List.of(header("X API")), Reason.INVALID_METHOD, any),
                new Refusal(
                        "32",
                        List.of(refusedPassword("{\"username\": {\"in\": \"header\", \"name\": \"Host\"},"
                                + " \"password\": {\"in\": \"header\", \"name\": \"X-Secret\"}}")),
                        Reason.INVALID_METHOD,
                        standard),
                new Refusal(
                        "33",
                        List.of(refusedApiKey("{\"in\": \"query\", \"name\": \"\"}")),
                        Reason.INVALID_METHOD,
                        standard),
                new Refusal(
                        "34",
                        List.of(refusedApiKey("{\"in\": \"cookie\", \"name\": \"a=b\"}")),
                        Reason.INVALID_METHOD,
                        standard),
                new Refusal(
                        "35",
                        List.of(
                                refusedApiKey("{\"in\": \"scheme\", \"name\": \"Token token\"}"),
                                refusedApiKey(
                                        "{\"in\": \"scheme\", \"name\": \"Token\", \"scheme_parameter\": \"a b\"}"),
                                refusedApiKey("{\"in\": \"scheme\", \"name\": \"Token\", \"scheme_parameter\": null}")),
                        Reason.INVALID_METHOD,
                        standard),
                new Refusal(
                        "36",
                        List.of(refusedPassword("{\"username\": {\"in\": \"header\", \"name\": \"X-User\"}}")),
                        Reason.INVALID_METHOD,
                        standard),
                new Refusal(
                        "37",
                        List.of(refusedPassword(
                                plaid.replace("}}", "}, \"realm\": {\"in\": \"header\", \"name\": \"X-Realm\"}}"))),
                        Reason.INVALID_METHOD,
                        standard),
                new Refusal(
                        "38",
                        List.of(refusedPassword("{\"in\": \"header\", \"name\": \"X-Secret\"}")),
                        Reason.INVALID_METHOD,
                        standard),
                new Refusal(
                        "39",
                        List.of(
                                refusedPassword("{\"username\": {\"in\": \"header\", \"name\": \"X-User\"},"
                                        + " \"password\": {\"in\": \"cookie\", \"name\": \"pw\"}}"),
                                refusedPassword("{\"username\": {\"in\": \"header\", \"name\": \"X-User\"},"
                                        + " \"password\": {\"in\": \"scheme\", \"name\": \"Token\"}}")),
                        Reason.INVALID_METHOD,
                        standard),
                new Refusal(
                        "40",
                        List.of(
                                refusedPassword(
                                        "{\"username\": {\"in\": \"header\", \"name\": \"X-User\"},"
                                                + " \"password\": {\"in\": \"header\", \"name\": \"X-Secret\", \"scheme_parameter\": \"p\"}}")),
                        Reason.INVALID_METHOD,
                        standard),
                new Refusal(
                        "41",
                        List.of(refusedPassword("{\"username\": {\"in\": \"header\", \"name\": \"X-Key\"},"
                                + " \"password\": {\"in\": \"header\", \"name\": \"x-key\"}}")),
                        Reason.INVALID_METHOD,
                        standard),
                new Refusal(
                        "42",
                        List.of(
                                "{\"token_type\": \"Keycard-Password\", \"access_token\": \"" + SECRET
                                        + "\", \"method\": " + plaid + "}",
                                "{\"token_type\": \"Keycard-Password\", \"username\": \"\", \"access_token\": \""
                                        + SECRET + "\", \"method\": " + plaid + "}"),
                        Reason.INVALID_CREDENTIAL,
                        standard),
                new Refusal(
                        "43",
                        List.of(
                                "{\"token_type\": \"Basic\", \"access_token\": \"" + SECRET + "\"}",
                                "{\"token_type\": \"Basic\", \"user_id\": \"\", \"access_token\": \"" + SECRET + "\"}",
                                "{\"token_type\": \"Basic\", \"user_id\": \"id-0123:b\", \"access_token\": \"" + SECRET
                                        + "\"}"),
                        Reason.INVALID_CREDENTIAL,
                        standard),
                new Refusal(
                        "44",
                        List.of(
                                "{\"token_type\": \"Keycard-API-Key\", \"access_token\": \"\", \"method\": {\"in\": \"header\", \"name\": \"X-API-Key\"}}"),
                        Reason.INVALID_CREDENTIAL,
                        standard),
                new Refusal(
                        "45",
                        List.of(
                                refusedApiKey(
                                        "{\"in\": \"header\", \"name\": \"X-API-Key\"}", SECRET + "\r\nX-Injected: 1"),
                                "{\"token_type\": \"Keycard-Password\", \"username\": \"id\\u0000x\", \"access_token\": \""
                                        + SECRET + "\"," + " \"method\": " + plaid + "}"),
                        Reason.INVALID_CREDENTIAL,
                        standard),
                new Refusal(
                        "46",
                        Stream.of(";", " ", ",", "\"", "\\", "\t", "\u00e9")
                                .map(c -> refusedApiKey("{\"in\": \"cookie\", \"name\": \"c\"}", "sk-01" + c + "23"))
                                .toList(),
                        Reason.INVALID_CREDENTIAL,
                        standard),
                new Refusal(
                        "47",
                        List.of(
                                refusedApiKey("{\"in\": \"header\", \"name\": \"X-API-Key\"}", " " + SECRET),
                                refusedApiKey("{\"in\": \"header\", \"name\": \"X-API-Key\"}", SECRET + " "),
                                refusedApiKey("{\"in\": \"header\", \"name\": \"X-API-Key\"}", SECRET + "\t"),
                                refusedApiKey("{\"in\": \"scheme\", \"name\": \"Token\"}", " " + SECRET),
                                "{\"token_type\": \"Keycard-Password\", \"username\": \"id-0123 \", \"access_token\": \""
                                        + SECRET + "\"," + " \"method\": " + plaid + "}"),
                        Reason.INVALID_CREDENTIAL,
                        standard));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("refusals")
    @DisplayName("placement refuses with the reason, and the message does not hold the secret")
    void refusal(Refusal row) {
        assertRefusal(row);
    }

    /** Rejects secrets and entries of the wrong JSON type. */
    static Stream<Refusal> moreRefusals() {
        Predicate<String> standard = TokenPresentation::defaultAllowHeader;
        return Stream.of(
                new Refusal(
                        "user_id that is not a string",
                        List.of("{\"token_type\": \"Basic\", \"user_id\": 7, \"access_token\": \"" + SECRET + "\"}"),
                        Reason.INVALID_CREDENTIAL,
                        standard),
                new Refusal(
                        "username that is not a string",
                        List.of("{\"token_type\": \"Keycard-Password\", \"username\": [\"u\"], \"access_token\": \""
                                + SECRET + "\", \"method\": " + PLAID_METHOD + "}"),
                        Reason.INVALID_CREDENTIAL,
                        standard),
                new Refusal(
                        "Keycard-Password entry that is not an object",
                        List.of(
                                refusedPassword(
                                        "{\"username\": \"X-User\", \"password\": {\"in\": \"header\", \"name\": \"X-Secret\"}}")),
                        Reason.INVALID_METHOD,
                        standard),
                new Refusal(
                        "Keycard-API-Key method that is not an object",
                        List.of(refusedApiKey("[\"header\", \"X-API-Key\"]")),
                        Reason.INVALID_METHOD,
                        standard));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("moreRefusals")
    @DisplayName("a secret or a method entry of the wrong JSON type is refused")
    void moreRefusal(Refusal row) {
        assertRefusal(row);
    }

    /**
     * Each response fails with the row's reason. The exception names the token type, and its
     * message names it first and holds none of the secrets.
     */
    private static void assertRefusal(Refusal row) {
        for (String response : row.responses()) {
            TokenResponse token = token(response);
            assertThatThrownBy(() -> TokenPresentation.of(token, row.allowHeader()))
                    .as(response)
                    .isExactlyInstanceOf(CredentialPlacementException.class)
                    .satisfies(thrown -> {
                        CredentialPlacementException e = (CredentialPlacementException) thrown;
                        assertThat(e.reason()).isEqualTo(row.reason());
                        assertThat(e.retryable()).isFalse();
                        assertThat(e.tokenType()).isEqualTo(token.tokenType());
                        assertThat(e.getMessage()).startsWith("\"" + token.tokenType() + "\": ");
                        assertThat(e.getMessage()).doesNotContain(SECRET);
                        for (Object secret : Arrays.asList(
                                token.accessToken(),
                                token.raw().get("username"),
                                token.raw().get("user_id"))) {
                            if (secret instanceof String value && !value.isEmpty()) {
                                assertThat(e.getMessage()).doesNotContain(value);
                            }
                        }
                    });
        }
    }

    @Test
    @DisplayName("token types compare by ASCII case only")
    void tokenTypeAsciiCase() {
        TokenResponse kelvin = token(apiKey("{\"in\": \"header\", \"name\": \"X-API-Key\"}")
                .replace("Keycard-API-Key", "Keycard-API-\u212Aey"));

        assertThatThrownBy(() -> TokenPresentation.of(kelvin))
                .isInstanceOfSatisfying(
                        CredentialPlacementException.class,
                        e -> assertThat(e.reason()).isEqualTo(Reason.UNSUPPORTED_TOKEN_TYPE));
    }

    @Test
    @DisplayName("defaultAllowRedirect allows the same scheme, host and port, with default ports matching")
    void defaultallowredirectAllowsTheSameSchemeHostAndPortWithDefaultPortsMatching() {
        List<List<String>> pairs = List.of(
                List.of("https://a.example/x", "https://a.example:443/y"),
                List.of("http://a.example/x", "http://a.example:80/y"),
                List.of("https://a.example/x", "http://a.example/x"),
                List.of("https://a.example/x", "https://b.example/x"),
                List.of("https://a.example/x", "https://a.example:8443/x"));

        assertThat(pairs.stream()
                        .map(p -> TokenPresentation.defaultAllowRedirect(URI.create(p.get(0)), URI.create(p.get(1)))))
                .containsExactly(true, true, false, false, false);
    }

    @Test
    @DisplayName("defaultAllowRedirect refuses a URL without a host")
    void defaultAllowRedirectNeedsHost() {
        assertThat(TokenPresentation.defaultAllowRedirect(
                        URI.create("mailto:x@a.example"), URI.create("https://a.example/")))
                .isFalse();
        assertThat(TokenPresentation.defaultAllowRedirect(URI.create("https://a.example/"), URI.create("/x")))
                .isFalse();
    }

    @Test
    @DisplayName("each reason exposes its stable code")
    void reasonCodes() {
        assertThat(Stream.of(Reason.values()).map(Reason::code))
                .containsExactly(
                        "unsupported_token_type",
                        "invalid_method",
                        "invalid_credential",
                        "invalid_origin",
                        "invalid_path",
                        "ambiguous_resource",
                        "too_many_redirects",
                        "redirect_refused");
    }

    @Test
    @DisplayName("defaultAllowRedirect compares hosts by ASCII case only")
    void defaultAllowRedirectAsciiCase() {
        assertThat(TokenPresentation.defaultAllowRedirect(
                        URI.create("https://API.Example/x"), URI.create("https://api.example/y")))
                .isTrue();
        assertThat(TokenPresentation.defaultAllowRedirect(
                        URI.create("https://github.com/x"), URI.create("https://g\u0130thub.com/x")))
                .isFalse();
    }

    @Test
    @DisplayName("printed forms show the names in each map, never the username or the password")
    void printedFormsShowTheNamesInEachMapNeverTheUsernameOrThePassword() {
        TokenResponse token = token("{\"token_type\": \"Keycard-Password\", \"username\": \"plaid-client-id\","
                + " \"access_token\": \"plaid-secret\", \"user_id\": \"uid-secret\", \"method\": " + PLAID_METHOD
                + "}");
        TokenPresentation presentation = TokenPresentation.of(token);

        assertThat(token.toString())
                .contains("Keycard-Password", "PLAID-CLIENT-ID", "PLAID-SECRET")
                .doesNotContain("plaid-client-id", "plaid-secret", "uid-secret");
        assertThat(presentation.toString())
                .contains("PLAID-CLIENT-ID", "PLAID-SECRET", "query=[]", "cookies=[]")
                .doesNotContain("plaid-client-id", "plaid-secret");
    }

    @Test
    @DisplayName("defaultAllowHeader allows Authorization and refuses every listed name in any case")
    void defaultAllowHeader() {
        assertThat(TokenPresentation.defaultAllowHeader("Authorization")).isTrue();
        assertThat(TokenPresentation.defaultAllowHeader("X-API-Key")).isTrue();
        assertThat(Stream.of(
                                "Connection",
                                "proxy-connection",
                                "KEEP-ALIVE",
                                "TE",
                                "Trailer",
                                "Transfer-Encoding",
                                "Upgrade",
                                "Proxy-Authenticate",
                                "Proxy-Authorization",
                                "Content-Length",
                                "Content-Type",
                                "Content-Encoding",
                                "Expect",
                                "Host",
                                "Forwarded",
                                "Cookie",
                                "x-forwarded-host",
                                "SEC-CH-UA")
                        .filter(TokenPresentation::defaultAllowHeader))
                .isEmpty();
    }

    @Test
    @DisplayName("method is deep-frozen in the token response")
    void methodIsFrozen() {
        TokenResponse token = token(apiKey("{\"in\": \"header\", \"name\": \"X-API-Key\"}"));

        assertThatThrownBy(() -> token.method().put("in", "query")).isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    @DisplayName("a token_type from the server is escaped in the message and kept as sent in tokenType()")
    void tokenTypeEscapedInMessage() {
        TokenResponse token = token("{\"token_type\": \"MAC\\r\\nX-Injected: \\\"1\\\\\"}");

        assertThatThrownBy(() -> TokenPresentation.of(token))
                .isInstanceOfSatisfying(CredentialPlacementException.class, e -> {
                    assertThat(e.reason()).isEqualTo(Reason.UNSUPPORTED_TOKEN_TYPE);
                    assertThat(e.tokenType()).isEqualTo("MAC\r\nX-Injected: \"1\\");
                    assertThat(e.getMessage())
                            .startsWith("\"MAC\\u000d\\u000aX-Injected: \\u00221\\u005c\": ")
                            .doesNotContain("\r", "\n");
                });
    }

    @Test
    @DisplayName("a token response without raw fails at construction")
    void rawIsRequired() {
        assertThatThrownBy(() -> new TokenResponse("t", "Bearer", null, List.of(), null, null, null, null))
                .isInstanceOf(NullPointerException.class)
                .hasMessage("raw");
    }

    static TokenResponse token(String json) {
        Map<String, Object> raw;
        try {
            raw = JSONObjectUtils.parse(json);
        } catch (ParseException e) {
            throw new AssertionError(json, e);
        }
        Map<String, Object> document = new LinkedHashMap<>(raw);
        document.putIfAbsent("access_token", "t");
        String accessToken = (String) document.get("access_token");
        @Nullable Object type = document.get("token_type");
        return new TokenResponse(
                accessToken, type == null ? "" : (String) type, null, List.of(), null, null, null, document);
    }

    private static String typed(String type) {
        return "{\"token_type\": " + json(type) + ", \"access_token\": " + json(SECRET) + "}";
    }

    private static String refusedApiKey(String method) {
        return apiKey(method, SECRET);
    }

    private static String refusedApiKey(String method, String key) {
        return apiKey(method, key);
    }

    private static String refusedPassword(String method) {
        return "{\"token_type\": \"Keycard-Password\", \"username\": \"user-0123\", \"access_token\": " + json(SECRET)
                + ", \"method\": " + method + "}";
    }

    private static String apiKey(String method) {
        return apiKey(method, "k");
    }

    private static String apiKey(String method, String key) {
        return "{\"token_type\": \"Keycard-API-Key\", \"access_token\": " + json(key) + ", \"method\": " + method + "}";
    }

    private static String header(String name) {
        return refusedApiKey("{\"in\": \"header\", \"name\": " + json(name) + "}");
    }

    private static String password(String method) {
        return "{\"token_type\": \"Keycard-Password\", \"username\": \"user\", \"access_token\": \"pw\", \"method\": "
                + method + "}";
    }

    private static String base64(String s) {
        return Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    /** A JSON string literal. */
    private static String json(String s) {
        StringBuilder out = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') {
                out.append('\\').append(c);
            } else if (c < 0x20) {
                out.append(String.format("\\u%04x", (int) c));
            } else {
                out.append(c);
            }
        }
        return out.append('"').toString();
    }
}
