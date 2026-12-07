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
                Arguments.of(URI.create("https://api.example/a"), "mailto:x@api.example", null));
    }

    @ParameterizedTest(name = "{0} + \"{1}\" = {2}")
    @MethodSource("references")
    void resolve(URI base, String reference, @Nullable String expected) {
        URI resolved = RequestUris.resolve(base, reference);

        assertThat(resolved == null ? null : resolved.toString()).isEqualTo(expected);
    }
}
