package ai.keycard.oauth.conformance;

import static ai.keycard.oauth.CredentialPlacement.applyCredential;
import static ai.keycard.oauth.CredentialPlacement.defaultAllowHeader;
import static ai.keycard.oauth.CredentialPlacement.defaultAllowRedirect;
import static ai.keycard.oauth.CredentialPlacement.placeCredential;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import ai.keycard.oauth.ClientCredentialsClient;
import ai.keycard.oauth.ClientSecret;
import ai.keycard.oauth.CredentialPlacement.Field;
import ai.keycard.oauth.CredentialPlacementException;
import ai.keycard.oauth.KeycardHttpTransport;
import ai.keycard.oauth.NetworkException;
import ai.keycard.oauth.TokenExchangeClient;
import ai.keycard.oauth.TokenResponse;
import ai.keycard.oauth.TransportRequest;
import ai.keycard.oauth.TransportResponse;
import ai.keycard.oauth.testing.StubZone;
import com.nimbusds.jose.util.JSONObjectUtils;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class CredentialPlacementConformanceTest {
    private static final URI ORIGIN = URI.create("https://api.example");
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    private static Map<String, String> field(String in, String name) {
        return Map.of("in", in, "name", name);
    }

    private static TokenResponse token(String type, String value, Map<String, Object> raw) {
        return new TokenResponse(value, type, null, List.of(), null, null, null, raw);
    }

    private static TokenResponse key(String in, String name) {
        return key(in, name, "k");
    }

    private static TokenResponse key(String in, String name, String value) {
        return token("Keycard-API-Key", value, Map.of("method", field(in, name)));
    }

    private static TokenResponse method(Object method) {
        return token("Keycard-API-Key", "k", Map.of("method", method));
    }

    private static Map<String, Object> passwordMethod() {
        return Map.of("username", field("header", "X-User"), "password", field("query", "pw"));
    }

    private static TokenResponse password(Map<String, String> username, Map<String, String> password, String user) {
        return token(
                "Keycard-Password",
                "pw-value",
                Map.of("username", user, "method", Map.of("username", username, "password", password)));
    }

    private static void refuses(ThrowingCallable call, String reason) {
        assertThatThrownBy(call).isInstanceOfSatisfying(CredentialPlacementException.class, error -> {
            assertThat(error.reason()).isEqualTo(reason);
            assertThat(error.retryable()).isFalse();
        });
    }

    private static StubZone zone(Map<String, Object> wire) {
        return StubZone.start()
                .serveDiscovery()
                .respond("POST", StubZone.TOKEN_PATH, 200, JSONObjectUtils.toJSONString(wire));
    }

    private static TokenResponse exchange(StubZone zone, URI resource) {
        return TokenExchangeClient.builder(zone.issuer())
                .credential(ClientSecret.of("client", "secret"))
                .build()
                .exchangeToken("subject", resource);
    }

    @Test
    @DisplayName("row 1: places the prescribed credential")
    void row1() {
        assertThat(placeCredential(token("Bearer", "t", Map.of())))
                .containsExactly(new Field("header", "Authorization", "Bearer t"));
    }

    @Test
    @DisplayName("row 2: places the prescribed credential")
    void row2() {
        try (StubZone zone = zone(Map.of("access_token", "t"))) {
            assertThat(placeCredential(exchange(zone, ORIGIN)))
                    .containsExactly(new Field("header", "Authorization", "Bearer t"));
        }
    }

    @Test
    @DisplayName("row 3: places the prescribed credential")
    void row3() {
        assertThat(placeCredential(token("", "t", Map.of())))
                .containsExactly(new Field("header", "Authorization", "Bearer t"));
    }

    @Test
    @DisplayName("row 4: places the prescribed credential")
    void row4() {
        assertThat(placeCredential(token("bearer", "t", Map.of("method", field("header", "X-Key")))))
                .containsExactly(new Field("header", "Authorization", "Bearer t"));
    }

    @Test
    @DisplayName("row 5: places the prescribed credential")
    void row5() {
        assertThat(placeCredential(token("Basic", "pw", Map.of("user_id", "svc"))))
                .containsExactly(new Field(
                        "header", "Authorization", "Basic " + ClientSecretConformanceTest.basic("svc", "pw")));
        assertThat(placeCredential(token("Basic", "p", Map.of("user_id", "é"))))
                .containsExactly(
                        new Field("header", "Authorization", "Basic " + ClientSecretConformanceTest.basic("é", "p")));
    }

    @Test
    @DisplayName("row 6: places the prescribed credential")
    void row6() {
        assertThat(placeCredential(key("header", "X-API-Key"))).containsExactly(new Field("header", "X-API-Key", "k"));
    }

    @Test
    @DisplayName("row 7: places the prescribed credential")
    void row7() {
        assertThat(placeCredential(key("header", "authorization")))
                .containsExactly(new Field("header", "authorization", "k"));
    }

    @Test
    @DisplayName("row 8: places the prescribed credential")
    void row8() {
        assertThat(placeCredential(key("query", "api_key"))).containsExactly(new Field("query", "api_key", "k"));
    }

    @Test
    @DisplayName("row 9: places the prescribed credential")
    void row9() {
        assertThat(placeCredential(key("cookie", "X-API-KEY"))).containsExactly(new Field("cookie", "X-API-KEY", "k"));
    }

    @Test
    @DisplayName("row 10: places the prescribed credential")
    void row10() {
        assertThat(placeCredential(key("scheme", "Sentry-Bearer")))
                .containsExactly(new Field("header", "Authorization", "Sentry-Bearer k"));
    }

    @Test
    @DisplayName("row 11: places the prescribed credential")
    void row11() {
        assertThat(placeCredential(token(
                        "Keycard-API-Key",
                        "u+abc123",
                        Map.of("method", Map.of("in", "scheme", "name", "Token", "scheme_parameter", "token")))))
                .containsExactly(new Field("header", "Authorization", "Token token=u+abc123"));
    }

    @Test
    @DisplayName("row 12: places the prescribed credential")
    void row12() {
        assertThat(placeCredential(token("keycard-api-key", "k", Map.of("method", field("header", "X-API-Key")))))
                .containsExactly(new Field("header", "X-API-Key", "k"));
    }

    @Test
    @DisplayName("row 13: places both password headers")
    void row13() {
        assertThat(placeCredential(password(
                        field("header", "PLAID-CLIENT-ID"), field("header", "PLAID-SECRET"), "plaid-client-id")))
                .containsExactly(
                        new Field("header", "PLAID-CLIENT-ID", "plaid-client-id"),
                        new Field("header", "PLAID-SECRET", "pw-value"));
    }

    @Test
    @DisplayName("row 14: places a password header and username query")
    void row14() {
        assertThat(placeCredential(password(field("query", "client_id"), field("header", "Authorization"), "svc")))
                .containsExactly(
                        new Field("query", "client_id", "svc"), new Field("header", "Authorization", "pw-value"));
    }

    @Test
    @DisplayName("row 15: places the prescribed credential")
    void row15() {
        assertThat(placeCredential(key("header", "Mcp-Session-Id")))
                .containsExactly(new Field("header", "Mcp-Session-Id", "k"));
    }

    @Test
    @DisplayName("row 16: accepts a custom header policy")
    void row16() {
        assertThat(placeCredential(key("header", "Host"), name -> true))
                .containsExactly(new Field("header", "Host", "k"));
    }

    @Test
    @DisplayName("row 17: places the prescribed credential")
    void row17() {
        assertThat(placeCredential(key("cookie", "k", "!#$%&'()*+-./09:<=>?@AZ[]^_`az{|}~")))
                .containsExactly(new Field("cookie", "k", "!#$%&'()*+-./09:<=>?@AZ[]^_`az{|}~"));
    }

    @Test
    @DisplayName("row 18: rejects invalid placement")
    void row18() {
        refuses(() -> placeCredential(token("MAC", "t", Map.of())), "unsupported_token_type");
        refuses(() -> placeCredential(token(" Bearer ", "t", Map.of())), "unsupported_token_type");
    }

    @Test
    @DisplayName("row 19: rejects invalid placement")
    void row19() {
        refuses(() -> placeCredential(token("N_A", "t", Map.of())), "unsupported_token_type");
    }

    @Test
    @DisplayName("row 20: rejects invalid placement")
    void row20() {
        refuses(() -> placeCredential(token("Keycard-API-Key", "k", Map.of())), "invalid_method");
    }

    @Test
    @DisplayName("row 21: rejects invalid placement")
    void row21() {
        refuses(() -> placeCredential(method("header")), "invalid_method");
    }

    @Test
    @DisplayName("row 22: rejects invalid placement")
    void row22() {
        refuses(() -> placeCredential(key("body", "x")), "invalid_method");
    }

    @Test
    @DisplayName("row 23: rejects invalid placement")
    void row23() {
        refuses(() -> placeCredential(key("Header", "x")), "invalid_method");
    }

    @Test
    @DisplayName("row 24: rejects invalid placement")
    void row24() {
        refuses(
                () -> placeCredential(method(Map.of("in", "header", "name", "x", "location", "header"))),
                "invalid_method");
    }

    @Test
    @DisplayName("row 25: rejects invalid placement")
    void row25() {
        refuses(() -> placeCredential(method(Map.of("name", "x"))), "invalid_method");
    }

    @Test
    @DisplayName("row 26: rejects invalid placement")
    void row26() {
        refuses(() -> placeCredential(method(Map.of("in", "header"))), "invalid_method");
    }

    @Test
    @DisplayName("row 27: rejects invalid placement")
    void row27() {
        refuses(
                () -> placeCredential(method(Map.of("in", "header", "name", "x", "scheme_parameter", "token"))),
                "invalid_method");
    }

    @Test
    @DisplayName("row 28: rejects invalid placement")
    void row28() {
        refuses(() -> placeCredential(key("header", "")), "invalid_method");
        refuses(() -> placeCredential(key("header", "X API")), "invalid_method");
    }

    @Test
    @DisplayName("row 29: blocks request-control headers by default")
    void row29() {
        for (String name : List.of(
                "Host",
                "transfer-encoding",
                "X-Forwarded-For",
                "Sec-Fetch-Mode",
                "cookie",
                "Content-Type",
                "content-encoding",
                "Expect")) {
            refuses(() -> placeCredential(key("header", name)), "invalid_method");
        }
    }

    @Test
    @DisplayName("row 30: accepts a stricter header policy")
    void row30() {
        refuses(
                () -> placeCredential(key("header", "X-Internal-User"), name -> !name.startsWith("X-Internal-")),
                "invalid_method");
    }

    @Test
    @DisplayName("row 31: validates header syntax with a permissive policy")
    void row31() {
        refuses(() -> placeCredential(key("header", "X API"), name -> true), "invalid_method");
    }

    @Test
    @DisplayName("row 32: rejects invalid placement")
    void row32() {
        refuses(
                () -> placeCredential(password(field("header", "Host"), field("query", "pw"), "svc")),
                "invalid_method");
    }

    @Test
    @DisplayName("row 33: rejects invalid placement")
    void row33() {
        refuses(() -> placeCredential(key("query", "")), "invalid_method");
    }

    @Test
    @DisplayName("row 34: rejects invalid placement")
    void row34() {
        refuses(() -> placeCredential(key("cookie", "a=b")), "invalid_method");
    }

    @Test
    @DisplayName("row 35: rejects invalid placement")
    void row35() {
        refuses(() -> placeCredential(key("scheme", "Token token")), "invalid_method");
        refuses(
                () -> placeCredential(method(Map.of("in", "scheme", "name", "Token", "scheme_parameter", "a b"))),
                "invalid_method");
    }

    @Test
    @DisplayName("row 36: rejects invalid placement")
    void row36() {
        refuses(
                () -> placeCredential(token(
                        "Keycard-Password", "k", Map.of("method", Map.of("username", field("header", "x"))))),
                "invalid_method");
    }

    @Test
    @DisplayName("row 37: rejects invalid placement")
    void row37() {
        refuses(
                () -> placeCredential(token(
                        "Keycard-Password",
                        "k",
                        Map.of(
                                "method",
                                Map.of(
                                        "username",
                                        field("header", "x"),
                                        "password",
                                        field("query", "p"),
                                        "realm",
                                        "r")))),
                "invalid_method");
    }

    @Test
    @DisplayName("row 38: rejects invalid placement")
    void row38() {
        refuses(
                () -> placeCredential(token("Keycard-Password", "k", Map.of("method", field("header", "x")))),
                "invalid_method");
    }

    @Test
    @DisplayName("row 39: rejects invalid placement")
    void row39() {
        refuses(() -> placeCredential(password(field("header", "x"), field("cookie", "p"), "svc")), "invalid_method");
        refuses(() -> placeCredential(password(field("header", "x"), field("scheme", "p"), "svc")), "invalid_method");
    }

    @Test
    @DisplayName("row 40: rejects invalid placement")
    void row40() {
        refuses(
                () -> placeCredential(password(
                        field("header", "x"), Map.of("in", "query", "name", "p", "scheme_parameter", "x"), "svc")),
                "invalid_method");
    }

    @Test
    @DisplayName("row 41: rejects invalid placement")
    void row41() {
        refuses(
                () -> placeCredential(password(field("header", "X-Key"), field("header", "x-key"), "svc")),
                "invalid_method");
    }

    @Test
    @DisplayName("row 42: rejects invalid placement")
    void row42() {
        refuses(
                () -> placeCredential(token("Keycard-Password", "k", Map.of("method", passwordMethod()))),
                "invalid_credential");
        refuses(
                () -> placeCredential(password(field("header", "X-User"), field("query", "pw"), "")),
                "invalid_credential");
    }

    @Test
    @DisplayName("row 43: rejects invalid placement")
    void row43() {
        refuses(() -> placeCredential(token("Basic", "pw", Map.of())), "invalid_credential");
        refuses(() -> placeCredential(token("Basic", "pw", Map.of("user_id", "a:b"))), "invalid_credential");
    }

    @Test
    @DisplayName("row 44: rejects invalid placement")
    void row44() {
        refuses(() -> placeCredential(key("header", "X-Key", "")), "invalid_credential");
    }

    @Test
    @DisplayName("row 45: rejects invalid placement")
    void row45() {
        refuses(() -> placeCredential(key("header", "X-Key", "a\r\nb")), "invalid_credential");
        refuses(
                () -> placeCredential(password(field("header", "X-User"), field("query", "pw"), "a\0b")),
                "invalid_credential");
    }

    @Test
    @DisplayName("row 46: rejects non-cookie-octets")
    void row46() {
        for (String value : List.of("a;b", "a b", "a,b", "a\"b", "a\\b", "a\tb", "aéb")) {
            refuses(() -> placeCredential(key("cookie", "k", value)), "invalid_credential");
        }
    }

    @Test
    @DisplayName("row 47: rejects invalid placement")
    void row47() {
        refuses(() -> placeCredential(key("header", "X-Key", " k")), "invalid_credential");
        refuses(() -> placeCredential(key("header", "X-Key", "k ")), "invalid_credential");
        refuses(() -> placeCredential(key("header", "X-Key", "k\t")), "invalid_credential");
        refuses(() -> placeCredential(key("scheme", "Token", " k")), "invalid_credential");
        refuses(
                () -> placeCredential(password(field("header", "X-User"), field("query", "pw"), "svc ")),
                "invalid_credential");
    }

    private static final class Recorder implements KeycardHttpTransport {
        final List<TransportRequest> sent = new ArrayList<>();
        final List<String> locations;

        Recorder(String... redirects) {
            this.locations = new ArrayList<>(List.of(redirects));
        }

        @Override
        public TransportResponse send(TransportRequest request) {
            sent.add(request);
            return locations.isEmpty()
                    ? new TransportResponse(200, Map.of(), "")
                    : new TransportResponse(302, Map.of("Location", List.of(locations.remove(0))), "");
        }
    }

    private static void send(KeycardHttpTransport client, String url, Map<String, String> headers) {
        client.send(new TransportRequest("GET", URI.create(url), headers, null, TIMEOUT));
    }

    private static TransportRequest sent(TokenResponse token, String url, Map<String, String> headers) {
        Recorder records = new Recorder();
        send(applyCredential(token, records, ORIGIN), url, headers);
        return records.sent.get(0);
    }

    @Test
    @DisplayName("row 48: removes Authorization and replaces targeted fields")
    void row48() {
        TransportRequest wire = sent(key("scheme", "Token"), ORIGIN + "/mcp", Map.of("Authorization", "Bearer old"));
        assertThat(wire.headers()).containsExactlyEntriesOf(Map.of("Authorization", "Token k"));
    }

    @Test
    @DisplayName("row 49: removes Authorization and replaces targeted fields")
    void row49() {
        TransportRequest wire = sent(key("header", "X-Key"), ORIGIN + "/mcp", Map.of("Authorization", "Bearer old"));
        assertThat(wire.headers()).containsExactlyEntriesOf(Map.of("X-Key", "k"));
    }

    @Test
    @DisplayName("row 50: removes Authorization and replaces targeted fields")
    void row50() {
        TransportRequest wire = sent(key("query", "api_key"), ORIGIN + "/mcp", Map.of("Authorization", "Bearer old"));
        assertThat(wire.headers()).isEmpty();
        assertThat(wire.uri().getRawQuery()).isEqualTo("api_key=k");
    }

    @Test
    @DisplayName("row 51: removes Authorization and replaces targeted fields")
    void row51() {
        TransportRequest wire = sent(key("header", "X-Key"), ORIGIN + "/mcp", Map.of("x-key", "old"));
        assertThat(wire.headers()).containsExactlyEntriesOf(Map.of("X-Key", "k"));
    }

    @Test
    @DisplayName("row 52: replaces only matching query names")
    void row52() {
        TransportRequest wire = sent(key("query", "api_key", "a b&c"), ORIGIN + "/mcp?x=1", Map.of());
        assertThat(wire.uri().getRawQuery()).isEqualTo("x=1&api_key=a+b%26c");
    }

    @Test
    @DisplayName("row 53: replaces only matching query names")
    void row53() {
        TransportRequest wire =
                sent(key("query", "api_key", "k"), ORIGIN + "/mcp?api_key=old&x=1&api_key=old2&y=%2F", Map.of());
        assertThat(wire.uri().getRawQuery()).isEqualTo("x=1&y=%2F&api_key=k");
    }

    @Test
    @DisplayName("row 54: replaces only matching query names")
    void row54() {
        TransportRequest wire = sent(key("query", "api_key", "k"), ORIGIN + "/mcp?api%5Fkey=old&API_KEY=1", Map.of());
        assertThat(wire.uri().getRawQuery()).isEqualTo("API_KEY=1&api_key=k");
    }

    @Test
    @DisplayName("row 55: replaces named cookies")
    void row55() {
        TransportRequest wire =
                sent(key("cookie", "X-API-KEY"), ORIGIN + "/mcp", Map.of("Cookie", "a=1; X-API-KEY=old; b=2"));
        assertThat(wire.headers()).containsExactlyEntriesOf(Map.of("Cookie", "a=1; b=2; X-API-KEY=k"));
    }

    @Test
    @DisplayName("row 56: replaces named cookies")
    void row56() {
        TransportRequest wire = sent(key("cookie", "X-API-KEY"), ORIGIN + "/mcp", Map.of("Cookie", "x-api-key=1"));
        assertThat(wire.headers()).containsExactlyEntriesOf(Map.of("Cookie", "x-api-key=1; X-API-KEY=k"));
    }

    @Test
    @DisplayName("row 57: replaces named cookies")
    void row57() {
        TransportRequest wire = sent(
                key("cookie", "X-API-KEY"),
                ORIGIN + "/mcp",
                Map.of("Cookie", "X-API-KEY=a; b=2", "cookie", "X-API-KEY=c"));
        assertThat(wire.headers()).containsExactlyEntriesOf(Map.of("Cookie", "b=2; X-API-KEY=k"));
    }

    @Test
    @DisplayName("row 58: rejects a refused token before transport use")
    void row58() {
        Recorder records = new Recorder();
        refuses(() -> applyCredential(token("MAC", "t", Map.of()), records, ORIGIN), "unsupported_token_type");
        assertThat(records.sent).isEmpty();
    }

    @Test
    @DisplayName("row 59: refuses invalid origins")
    void row59() {
        Recorder records = new Recorder();
        for (String origin : List.of("http://api.example", "ftp://api.example", "api.example", "https:///")) {
            refuses(() -> applyCredential(key("header", "X-Key"), records, URI.create(origin)), "invalid_origin");
        }
        assertThat(records.sent).isEmpty();
    }

    @Test
    @DisplayName("row 60: allows loopback HTTP")
    void row60() {
        for (String url : List.of("http://localhost:8080", "http://127.0.0.1", "http://[::1]:3000")) {
            Recorder records = new Recorder();
            send(applyCredential(key("header", "X-Key"), records, URI.create(url)), url + "/mcp", Map.of());
            assertThat(records.sent.get(0).headers()).containsEntry("X-Key", "k");
        }
    }

    @Test
    @DisplayName("row 61: compares effective default ports")
    void row61() {
        Recorder records = new Recorder();
        send(applyCredential(key("header", "X-Key"), records, URI.create(ORIGIN + ":443")), ORIGIN + "/mcp", Map.of());
        assertThat(records.sent.get(0).headers()).containsEntry("X-Key", "k");
    }

    @Test
    @DisplayName("row 62: sends off-origin requests unchanged")
    void row62() {
        Map<String, String> headers = Map.of("Authorization", "Bearer app");
        TransportRequest wire = sent(key("header", "X-Key"), "https://other.example/x", headers);
        assertThat(wire.headers()).isEqualTo(headers);
        assertThat(wire.uri()).isEqualTo(URI.create("https://other.example/x"));
    }

    @Test
    @DisplayName("row 63: redacts query credentials from transport errors")
    void row63() {
        KeycardHttpTransport transport = request -> {
            throw new NetworkException(
                    "cannot connect to " + request.uri(), new IllegalArgumentException(request.toString()));
        };
        var client = applyCredential(key("query", "api_key", "opaque-secret"), transport, ORIGIN);
        assertThatThrownBy(() -> send(client, ORIGIN + "/mcp", Map.of()))
                .isInstanceOf(NetworkException.class)
                .hasNoCause()
                .hasMessageNotContaining("opaque-secret")
                .hasMessageNotContaining("api_key");
    }

    @Test
    @DisplayName("row 64: refuses other schemes, hosts, and ports")
    void row64() {
        for (String location :
                List.of("https://other.example/mcp", "http://api.example/mcp", "https://api.example:8443/mcp")) {
            Recorder records = new Recorder(location);
            var client = applyCredential(key("header", "X-Key"), records, ORIGIN);
            assertThatThrownBy(() -> send(client, ORIGIN + "/mcp", Map.of()))
                    .isInstanceOfSatisfying(CredentialPlacementException.class, error -> {
                        assertThat(error.reason()).isEqualTo("redirect_refused");
                        assertThat(error.getMessage())
                                .contains(URI.create(location).getHost())
                                .doesNotContain(location);
                    });
            assertThat(records.sent).hasSize(1);
        }
    }

    @Test
    @DisplayName("row 65: omits the redirect query from the error")
    void row65() {
        Recorder records = new Recorder("https://other.example/mcp?api_key=opaque-secret");
        var client = applyCredential(key("query", "api_key", "opaque-secret"), records, ORIGIN);
        assertThatThrownBy(() -> send(client, ORIGIN + "/mcp", Map.of()))
                .isInstanceOf(CredentialPlacementException.class)
                .hasMessageNotContaining("opaque-secret")
                .hasMessageNotContaining("api_key");
        assertThat(records.sent).hasSize(1);
    }

    @Test
    @DisplayName("row 66: places the header once on a same-origin redirect")
    void row66() {
        Recorder records = new Recorder(ORIGIN + ":443/mcp");
        send(applyCredential(key("header", "X-Key"), records, ORIGIN), ORIGIN + "/old", Map.of());
        assertThat(records.sent).hasSize(2);
        assertThat(records.sent.get(1).headers()).containsExactlyEntriesOf(Map.of("X-Key", "k"));
    }

    @Test
    @DisplayName("row 67: places the query again on a same-origin redirect")
    void row67() {
        Recorder records = new Recorder(ORIGIN + "/mcp");
        send(applyCredential(key("query", "api_key"), records, ORIGIN), ORIGIN + "/old", Map.of());
        assertThat(records.sent.get(1).uri()).isEqualTo(URI.create(ORIGIN + "/mcp?api_key=k"));
    }

    @Test
    @DisplayName("row 68: checks every redirect before sending")
    void row68() {
        Recorder records = new Recorder(ORIGIN + "/b", "https://other.example/c");
        List<List<URI>> seen = new ArrayList<>();
        var client = applyCredential(
                key("header", "X-Key"), records, ORIGIN, name -> defaultAllowHeader(name), (from, to) -> {
                    seen.add(List.of(from, to));
                    return defaultAllowRedirect(from, to);
                });
        refuses(() -> send(client, ORIGIN + "/a", Map.of()), "redirect_refused");
        assertThat(records.sent).hasSize(2);
        assertThat(seen)
                .containsExactly(
                        List.of(ORIGIN.resolve("/a"), ORIGIN.resolve("/b")),
                        List.of(ORIGIN.resolve("/b"), URI.create("https://other.example/c")));
    }

    @Test
    @DisplayName("row 69: allows a stricter redirect policy")
    void row69() {
        Recorder records = new Recorder(ORIGIN + "/new");
        var client = applyCredential(
                key("header", "X-Key"), records, ORIGIN, name -> defaultAllowHeader(name), (from, to) -> false);
        refuses(() -> send(client, ORIGIN + "/old", Map.of()), "redirect_refused");
        assertThat(records.sent).hasSize(1);
    }

    @Test
    @DisplayName("row 70: strips placed fields on an allowed cross-origin hop")
    void row70() {
        Recorder records = new Recorder("https://other.example/mcp?pw=x");
        var token = password(field("header", "X-User"), field("query", "pw"), "svc");
        var client = applyCredential(token, records, ORIGIN, name -> defaultAllowHeader(name), (from, to) -> true);
        send(client, ORIGIN + "/mcp", Map.of("X-User", "old"));
        assertThat(records.sent).hasSize(2);
        assertThat(records.sent.get(0).headers()).containsEntry("X-User", "svc");
        assertThat(records.sent.get(0).uri().getRawQuery()).isEqualTo("pw=pw-value");
        assertThat(records.sent.get(1).headers()).isEmpty();
        assertThat(records.sent.get(1).uri()).isEqualTo(URI.create("https://other.example/mcp"));
    }

    @Test
    @DisplayName("row 71: compares schemes, hosts, and effective ports")
    void row71() {
        assertThat(defaultAllowRedirect(URI.create("https://a.example/x"), URI.create("https://a.example:443/y")))
                .isTrue();
        assertThat(defaultAllowRedirect(URI.create("http://a.example/x"), URI.create("http://a.example:80/y")))
                .isTrue();
        for (String url : List.of("http://a.example/x", "https://b.example/x", "https://a.example:8443/x")) {
            assertThat(defaultAllowRedirect(URI.create("https://a.example/x"), URI.create(url)))
                    .isFalse();
        }
    }

    @Test
    @DisplayName("row 72: printed forms omit secrets and show field locations and names")
    void row72() {
        var token = password(field("header", "X-User"), field("query", "pw"), "opaque-user");
        assertThat(token.toString()).doesNotContain("opaque-user", "pw-value");
        assertThat(placeCredential(token).toString())
                .contains("in=header, name=X-User", "in=query, name=pw")
                .doesNotContain("opaque-user", "pw-value");
    }

    private static List<TokenResponse> grants(Map<String, Object> fields) {
        Map<String, Object> wire = new LinkedHashMap<>(fields);
        wire.put("access_token", "opaque-secret");
        try (StubZone zone = zone(wire)) {
            return List.of(
                    exchange(zone, ORIGIN),
                    ClientCredentialsClient.builder(zone.issuer())
                            .credential(ClientSecret.of("client", "secret"))
                            .build()
                            .requestToken());
        }
    }

    @Test
    @DisplayName("row 28: exchange and client credentials row 5a preserve the key method")
    void keyGrantFields() {
        var method = field("header", "X-Key");
        for (TokenResponse token : grants(Map.of("token_type", "Keycard-API-Key", "method", method))) {
            assertThat(token.tokenType()).isEqualTo("Keycard-API-Key");
            assertThat(token.method()).isEqualTo(method);
        }
    }

    @Test
    @DisplayName("row 29: exchange and client credentials row 5b preserve the password method and username")
    void passwordGrantFields() {
        for (TokenResponse token :
                grants(Map.of("token_type", "Keycard-Password", "username", "svc", "method", passwordMethod()))) {
            assertThat(token.tokenType()).isEqualTo("Keycard-Password");
            assertThat(token.method()).isEqualTo(passwordMethod());
            assertThat(token.username()).isEqualTo("svc");
        }
    }

    @Test
    @DisplayName("row 30: exchange and client credentials row 5c preserve the Basic user ID")
    void basicGrantFields() {
        for (TokenResponse token : grants(Map.of("token_type", "Basic", "user_id", "svc"))) {
            assertThat(token.tokenType()).isEqualTo("Basic");
            assertThat(token.userId()).isEqualTo("svc");
        }
    }

    @Test
    @DisplayName("row 31: exchange accepts an arbitrary token type")
    void arbitraryTokenType() {
        try (StubZone zone = zone(Map.of("token_type", "MAC", "access_token", "opaque-secret"))) {
            assertThat(exchange(zone, ORIGIN).tokenType()).isEqualTo("MAC");
        }
    }

    @Test
    void grantsDoNotValidateMethods() {
        for (TokenResponse token : grants(Map.of("token_type", "Keycard-API-Key", "method", "not a method"))) {
            assertThat(token.method()).isEqualTo("not a method");
        }
    }

    private static StubZone.RecordedRequest echo(Map<String, Object> wire) {
        Map<String, Object> payload = new LinkedHashMap<>(wire);
        payload.put("access_token", "opaque-secret");
        try (StubZone zone = zone(payload);
                StubZone echo = StubZone.start().respond("GET", "/mcp", 200, "{}")) {
            URI resource = echo.url("/mcp");
            TokenResponse token = exchange(zone, resource);
            assertThat(token.tokenType()).isEqualTo(wire.get("token_type"));
            assertThat(zone.requests(StubZone.TOKEN_PATH).get(0).formParams().get("resource"))
                    .containsExactly(resource.toString());
            var client = applyCredential(token, KeycardHttpTransport.create(), resource);
            assertThat(client.send(TransportRequest.get(resource, TIMEOUT)).status())
                    .isEqualTo(200);
            return echo.requests("/mcp").get(0);
        }
    }

    @Test
    @DisplayName("row 1: integration exchanges and places an API key at the echo server")
    void echoApiKey() {
        var wire = echo(Map.of("token_type", "Keycard-API-Key", "method", field("header", "X-Key")));
        assertThat(wire.header("X-Key")).isEqualTo("opaque-secret");
        assertThat(wire.header("Authorization")).isNull();
    }

    @Test
    @DisplayName("row 2: integration exchanges and places a password at the echo server")
    void echoPassword() {
        var wire = echo(Map.of("token_type", "Keycard-Password", "username", "svc", "method", passwordMethod()));
        assertThat(wire.header("X-User")).isEqualTo("svc");
        assertThat(wire.rawQuery()).isEqualTo("pw=opaque-secret");
        assertThat(wire.header("Authorization")).isNull();
    }

    @Test
    @DisplayName("row 3: integration places Bearer or Basic without a method")
    void echoBearerAndBasic() {
        assertThat(echo(Map.of("token_type", "Bearer")).header("Authorization")).isEqualTo("Bearer opaque-secret");
        assertThat(echo(Map.of("token_type", "Basic", "user_id", "s")).header("Authorization"))
                .isEqualTo("Basic " + ClientSecretConformanceTest.basic("s", "opaque-secret"));
    }
}
