package ai.keycard.oauth;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.util.stream.Stream;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class RequestUrisTest {

    /** The base URL of the examples in RFC 3986 §5.4. */
    private static final URI RFC_BASE = URI.create("http://a/b/c/d;p?q");

    /**
     * RFC 3986 §5.4.1 and §5.4.2, then cases for redirects. A reference that java.net.URI parses
     * as opaque, such as {@code g:h}, resolves to {@code null}: it has no host to send to.
     */
    static Stream<Arguments> references() {
        return Stream.of(
                Arguments.of(RFC_BASE, "g:h", null),
                Arguments.of(RFC_BASE, "g", "http://a/b/c/g"),
                Arguments.of(RFC_BASE, "./g", "http://a/b/c/g"),
                Arguments.of(RFC_BASE, "g/", "http://a/b/c/g/"),
                Arguments.of(RFC_BASE, "/g", "http://a/g"),
                Arguments.of(RFC_BASE, "//g", "http://g"),
                Arguments.of(RFC_BASE, "?y", "http://a/b/c/d;p?y"),
                Arguments.of(RFC_BASE, "g?y", "http://a/b/c/g?y"),
                Arguments.of(RFC_BASE, "#s", "http://a/b/c/d;p?q#s"),
                Arguments.of(RFC_BASE, "g#s", "http://a/b/c/g#s"),
                Arguments.of(RFC_BASE, "g?y#s", "http://a/b/c/g?y#s"),
                Arguments.of(RFC_BASE, ";x", "http://a/b/c/;x"),
                Arguments.of(RFC_BASE, "g;x", "http://a/b/c/g;x"),
                Arguments.of(RFC_BASE, "g;x?y#s", "http://a/b/c/g;x?y#s"),
                Arguments.of(RFC_BASE, "", "http://a/b/c/d;p?q"),
                Arguments.of(RFC_BASE, ".", "http://a/b/c/"),
                Arguments.of(RFC_BASE, "./", "http://a/b/c/"),
                Arguments.of(RFC_BASE, "..", "http://a/b/"),
                Arguments.of(RFC_BASE, "../", "http://a/b/"),
                Arguments.of(RFC_BASE, "../g", "http://a/b/g"),
                Arguments.of(RFC_BASE, "../..", "http://a/"),
                Arguments.of(RFC_BASE, "../../", "http://a/"),
                Arguments.of(RFC_BASE, "../../g", "http://a/g"),
                Arguments.of(RFC_BASE, "../../../g", "http://a/g"),
                Arguments.of(RFC_BASE, "../../../../g", "http://a/g"),
                Arguments.of(RFC_BASE, "/./g", "http://a/g"),
                Arguments.of(RFC_BASE, "/../g", "http://a/g"),
                Arguments.of(RFC_BASE, "g.", "http://a/b/c/g."),
                Arguments.of(RFC_BASE, ".g", "http://a/b/c/.g"),
                Arguments.of(RFC_BASE, "g..", "http://a/b/c/g.."),
                Arguments.of(RFC_BASE, "..g", "http://a/b/c/..g"),
                Arguments.of(RFC_BASE, "./../g", "http://a/b/g"),
                Arguments.of(RFC_BASE, "./g/.", "http://a/b/c/g/"),
                Arguments.of(RFC_BASE, "g/./h", "http://a/b/c/g/h"),
                Arguments.of(RFC_BASE, "g/../h", "http://a/b/c/h"),
                Arguments.of(RFC_BASE, "g;x=1/./y", "http://a/b/c/g;x=1/y"),
                Arguments.of(RFC_BASE, "g;x=1/../y", "http://a/b/c/y"),
                Arguments.of(RFC_BASE, "g?y/./x", "http://a/b/c/g?y/./x"),
                Arguments.of(RFC_BASE, "g?y/../x", "http://a/b/c/g?y/../x"),
                Arguments.of(RFC_BASE, "g#s/./x", "http://a/b/c/g#s/./x"),
                Arguments.of(RFC_BASE, "g#s/../x", "http://a/b/c/g#s/../x"),
                Arguments.of(RFC_BASE, "http:g", null),
                Arguments.of(URI.create("https://api.example"), "x", "https://api.example/x"),
                Arguments.of(
                        URI.create("https://api.example/a"), "https://api.example/a/../b", "https://api.example/b"),
                Arguments.of(URI.create("https://api.example/a"), "/a/%2e%2e/b", "https://api.example/a/%2e%2e/b"),
                Arguments.of(URI.create("https://api.example/a"), "/a b", null),
                Arguments.of(URI.create("https://api.example/a"), "mailto:x@api.example", null),
                Arguments.of(URI.create("https://api.example/a"), "https:/x", null),
                Arguments.of(URI.create("https://api.example/a"), "//:80/x", null),
                Arguments.of(URI.create("https://api.example/a"), "//u@/x", null));
    }

    @ParameterizedTest(name = "{0} + \"{1}\" = {2}")
    @MethodSource("references")
    void resolve(URI base, String reference, @Nullable String expected) {
        URI resolved = RequestUris.resolve(base, reference);

        assertThat(resolved == null ? null : resolved.toString()).isEqualTo(expected);
    }

    /**
     * A path has a dot segment after one decoding of {@code %2E} and {@code %2F}. Other escapes
     * stay as written. {@link URI} refuses a malformed escape, so none appears here.
     */
    static Stream<Arguments> dotSegments() {
        return Stream.of(
                Arguments.of("/a/./b", true),
                Arguments.of("/a/../b", true),
                Arguments.of("/a/..", true),
                Arguments.of("/a/%2e/b", true),
                Arguments.of("/a/%2E%2e/b", true),
                Arguments.of("/a/.%2E/b", true),
                Arguments.of("/a/x%2F../b", true),
                Arguments.of("/a/%2e%2e%2fb", true),
                Arguments.of("/a/%ff/../b", true),
                Arguments.of("/a/..b", false),
                Arguments.of("/a/...", false),
                Arguments.of("/a/.b/", false),
                Arguments.of("/a/%2e%2e%2e", false),
                Arguments.of("/a/%252e%252e/b", false),
                Arguments.of("/a/%41%2e/b", false),
                Arguments.of("/a/..%5cadmin", false),
                Arguments.of("/", false),
                Arguments.of("", false));
    }

    @ParameterizedTest(name = "\"{0}\" = {1}")
    @MethodSource("dotSegments")
    void hasDotSegment(String rawPath, boolean expected) {
        assertThat(RequestUris.hasDotSegment(URI.create("https://api.example" + rawPath)))
                .isEqualTo(expected);
    }

    @org.junit.jupiter.api.Test
    void opaqueUriHasNoDotSegment() {
        assertThat(RequestUris.hasDotSegment(URI.create("mailto:../x"))).isFalse();
    }

    /** Removing {@code api_key}: the other parameters keep their order and bytes. */
    static Stream<Arguments> withoutApiKey() {
        return Stream.of(
                Arguments.of("https://api.example/x?api_key=k", "https://api.example/x"),
                Arguments.of("https://api.example/x?api_key=k#f", "https://api.example/x#f"),
                Arguments.of("https://api.example/x?", "https://api.example/x"),
                Arguments.of("https://api.example/x", "https://api.example/x"),
                Arguments.of("https://api.example/x?a=1&api_key&b=%2F", "https://api.example/x?a=1&b=%2F"),
                Arguments.of("https://api.example/x?%ff=1&api_key=k", "https://api.example/x?%ff=1"),
                Arguments.of("https://api.example/x?api%5Fkey=1&a", "https://api.example/x?a"));
    }

    @ParameterizedTest(name = "{0} -> {1}")
    @MethodSource("withoutApiKey")
    void withoutQueryParameters(String uri, String expected) {
        assertThat(RequestUris.withoutQueryParameters(URI.create(uri), java.util.Set.of("api_key")))
                .hasToString(expected);
    }

    @org.junit.jupiter.api.Test
    void withQueryParameterAfterEmptyQuery() {
        assertThat(RequestUris.withQueryParameter(URI.create("https://api.example/x?"), "api_key", "k"))
                .hasToString("https://api.example/x?api_key=k");
    }

    /** RFC 3986 §5.2.4 on paths that the resolver does not produce, such as a leading {@code ../}. */
    static Stream<Arguments> dotSegmentRemoval() {
        return Stream.of(
                Arguments.of("../a", "a"),
                Arguments.of("./a", "a"),
                Arguments.of(".", ""),
                Arguments.of("..", ""),
                Arguments.of("a/../b", "/b"),
                Arguments.of("/a/./b/../c", "/a/c"));
    }

    @ParameterizedTest(name = "\"{0}\" -> \"{1}\"")
    @MethodSource("dotSegmentRemoval")
    void removeDotSegments(String path, String expected) {
        assertThat(RequestUris.removeDotSegments(path)).isEqualTo(expected);
    }

    /** Which origins may receive a credential. */
    static Stream<Arguments> validOrigins() {
        return Stream.of(
                Arguments.of("https://api.example", true),
                Arguments.of("http://localhost:8080", true),
                Arguments.of("http://127.1.2.3", true),
                Arguments.of("http://[::1]", true),
                Arguments.of("http://127.0.0.256", false),
                Arguments.of("http://127.0.0.0001", false),
                Arguments.of("http://127.0.0.x", false),
                Arguments.of("http://10.0.0.1", false),
                Arguments.of("http://[::ffff:127.0.0.1]", false),
                Arguments.of("http://[fe80::1]", false),
                Arguments.of("http://[::1%25lo0]", false),
                Arguments.of("ftp://localhost", false),
                Arguments.of("mailto:x@localhost", false),
                Arguments.of("/x", false));
    }

    @ParameterizedTest(name = "{0} = {1}")
    @MethodSource("validOrigins")
    void validOrigin(String uri, boolean expected) {
        assertThat(RequestUris.validOrigin(URI.create(uri))).isEqualTo(expected);
    }

    /** Removing {@code api_key} from a {@code Location} value, which need not parse as a URI. */
    static Stream<Arguments> referencesWithoutApiKey() {
        return Stream.of(
                Arguments.of("/a b?api_key=k&y=1", "/a b?y=1"),
                Arguments.of("?api_key=k", ""),
                Arguments.of("/x?%zz=1&api_key=k#f", "/x?%zz=1#f"),
                Arguments.of("/x?api%5Fkey=k&%5Fkey", "/x?%5Fkey"),
                Arguments.of("/x#?api_key=k", "/x#?api_key=k"),
                Arguments.of("/x", "/x"));
    }

    @ParameterizedTest(name = "{0} -> {1}")
    @MethodSource("referencesWithoutApiKey")
    void referenceWithoutQueryParameters(String reference, String expected) {
        assertThat(RequestUris.withoutQueryParameters(reference, java.util.Set.of("api_key")))
                .isEqualTo(expected);
    }
}
