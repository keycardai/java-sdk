package ai.keycard.oauth.testing;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Builds expected HTTP Basic {@code Authorization} values at run time.
 *
 * <p>Tests assert on these values instead of base64 literals so that secret scanners do not report the test
 * credentials as leaked HTTP Basic headers. The id and secret are encoded as given: pass them already
 * percent-encoded when the test covers RFC 6749 section 2.3.1 encoding.
 */
public final class BasicAuth {

    private BasicAuth() {}

    /**
     * Returns the full header value, {@code Basic base64(id:secret)}.
     *
     * @param id the user or client id, as it should appear before encoding
     * @param secret the password or client secret, as it should appear before encoding
     * @return the {@code Authorization} header value
     */
    public static String header(String id, String secret) {
        return "Basic " + credentials(id, secret);
    }

    /**
     * Returns the base64 of {@code id:secret} in UTF-8, without the {@code Basic} scheme.
     *
     * @param id the user or client id, as it should appear before encoding
     * @param secret the password or client secret, as it should appear before encoding
     * @return the base64 credentials
     */
    public static String credentials(String id, String secret) {
        return Base64.getEncoder().encodeToString((id + ":" + secret).getBytes(StandardCharsets.UTF_8));
    }
}
