package ai.keycard.oauth;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;

/** Origins, paths and query parameters of request URLs, as Credential Placement defines them. */
final class RequestUris {

    private static final String HEX = "0123456789ABCDEF";
    private static final Pattern ENCODED_DOT = Pattern.compile("%2[eE]");
    private static final Pattern ENCODED_SLASH = Pattern.compile("%2[fF]");

    private RequestUris() {}

    static URI requireAuthorizationServerUrl(URI uri, String field) {
        if (!validOrigin(uri)) {
            throw new ConfigurationException(field + " must be an HTTPS URL or an HTTP URL with a loopback host");
        }
        return uri;
    }

    /**
     * The scheme, host and port of a URL, with ASCII letters lowercased and the default port
     * filled in for {@code http} and {@code https}. Two URLs share an origin exactly when their
     * values are equal.
     *
     * @return the origin, or {@code null} when the URL has no scheme or host. {@link URI} has no
     *     host for a non-ASCII hostname, so such a URL never shares an origin.
     */
    static @Nullable String origin(URI uri) {
        if (uri.getScheme() == null || uri.getHost() == null) {
            return null;
        }
        String scheme = Ascii.toLowerCase(uri.getScheme());
        int port = uri.getPort();
        if (port == -1) {
            port = scheme.equals("https") ? 443 : scheme.equals("http") ? 80 : -1;
        }
        return scheme + "://" + Ascii.toLowerCase(uri.getHost()) + ":" + port;
    }

    /**
     * The scheme, host and port as written, for a message. It leaves out user info, the path and
     * the query, which can hold a credential.
     */
    static String displayOrigin(URI uri) {
        return uri.getScheme() + "://" + uri.getHost() + (uri.getPort() == -1 ? "" : ":" + uri.getPort());
    }

    /**
     * Whether a credential for this URL may be sent: an {@code https} URL with a host, or an
     * {@code http} URL whose host is {@code localhost}, an address in {@code 127.0.0.0/8}, or
     * {@code ::1}. An IPv4-mapped address such as {@code ::ffff:127.0.0.1} is not {@code ::1}.
     */
    static boolean validOrigin(URI uri) {
        String host = uri.getHost();
        if (uri.getScheme() == null || host == null || host.isEmpty()) {
            return false;
        }
        String scheme = Ascii.toLowerCase(uri.getScheme());
        if (scheme.equals("https")) {
            return true;
        }
        if (!scheme.equals("http")) {
            return false;
        }
        return Ascii.equalsIgnoreCase(host, "localhost") || isLoopbackIpv4(host) || isIpv6Loopback(host);
    }

    private static boolean isLoopbackIpv4(String host) {
        String[] octets = host.split("\\.", -1);
        if (octets.length != 4) {
            return false;
        }
        for (String octet : octets) {
            if (octet.isEmpty() || octet.length() > 3 || !octet.chars().allMatch(c -> c >= '0' && c <= '9')) {
                return false;
            }
            if (Integer.parseInt(octet) > 255) {
                return false;
            }
        }
        return octets[0].equals("127");
    }

    /**
     * Whether a bracketed IPv6 literal, as {@link URI#getHost} returns it, is {@code ::1}. With the
     * brackets, {@link InetAddress#getByName} parses the literal and never looks up a name.
     */
    private static boolean isIpv6Loopback(String host) {
        if (!host.startsWith("[") || host.contains("%")) {
            return false;
        }
        try {
            InetAddress address = InetAddress.getByName(host);
            return address instanceof Inet6Address && address.isLoopbackAddress();
        } catch (UnknownHostException e) {
            return false;
        }
    }

    /**
     * Normalizes percent-encoding in a raw path (RFC 3986 §6.2.2.1 and §6.2.2.2). Hex digits in
     * each escape are uppercased, and escapes of unreserved characters are decoded. Other escapes,
     * such as {@code %2F}, stay encoded.
     */
    static String normalizePath(String rawPath) {
        if (rawPath.indexOf('%') < 0) {
            return rawPath;
        }
        StringBuilder out = new StringBuilder(rawPath.length());
        for (int i = 0; i < rawPath.length(); i++) {
            char c = rawPath.charAt(i);
            int value = c == '%' ? escapedByte(rawPath, i) : -1;
            if (value < 0) {
                out.append(c);
            } else if (isUnreserved(value)) {
                out.append((char) value);
                i += 2;
            } else {
                out.append('%').append(HEX.charAt(value >> 4)).append(HEX.charAt(value & 0xF));
                i += 2;
            }
        }
        return out.toString();
    }

    /**
     * Whether the path, percent-decoded once, has a {@code .} or {@code ..} segment (RFC 3986
     * §3.3). Only {@code %2E} and {@code %2F} can make such a segment, so only they are decoded,
     * without regard to case. Servers resolve dot segments in different ways, and the SDK cannot
     * tell which resource such a request reaches.
     */
    static boolean hasDotSegment(URI uri) {
        String rawPath = uri.getRawPath();
        if (rawPath == null) {
            return false;
        }
        String decoded = ENCODED_DOT
                .matcher(ENCODED_SLASH.matcher(rawPath).replaceAll("/"))
                .replaceAll(".");
        for (String segment : decoded.split("/", -1)) {
            if (segment.equals(".") || segment.equals("..")) {
                return true;
            }
        }
        return false;
    }

    /**
     * Removes every query parameter whose form-decoded name equals one of {@code names}, compared
     * with case. The other parameters keep their order and their bytes.
     */
    static URI withoutQueryParameters(URI uri, Collection<String> names) {
        return URI.create(withoutQueryParameters(uri.toString(), names));
    }

    /**
     * Removes every query parameter whose form-decoded name equals one of {@code names} from a URL
     * reference, such as a {@code Location} value. The reference does not have to parse as a URI.
     * The rest keeps its bytes. A name with a malformed escape is compared as written.
     */
    static String withoutQueryParameters(String reference, Collection<String> names) {
        int question = reference.indexOf('?');
        int hash = reference.indexOf('#');
        if (names.isEmpty() || question < 0 || (hash >= 0 && hash < question)) {
            return reference;
        }
        int end = hash < 0 ? reference.length() : hash;
        List<String> kept = new ArrayList<>();
        for (String parameter : reference.substring(question + 1, end).split("&", -1)) {
            if (!names.contains(formDecodedName(parameter))) {
                kept.add(parameter);
            }
        }
        if (kept.size() == 1 && kept.get(0).isEmpty()) {
            kept.clear();
        }
        return reference.substring(0, question)
                + (kept.isEmpty() ? "" : "?" + String.join("&", kept))
                + reference.substring(end);
    }

    /** Appends {@code name=value}, form-encoded, after the existing parameters. */
    static URI withQueryParameter(URI uri, String name, String value) {
        String parameter = URLEncoder.encode(name, StandardCharsets.UTF_8) + "="
                + URLEncoder.encode(value, StandardCharsets.UTF_8);
        String rawQuery = uri.getRawQuery();
        return withRawQuery(uri, rawQuery == null || rawQuery.isEmpty() ? parameter : rawQuery + "&" + parameter);
    }

    /**
     * Resolves a {@code Location} value against the URL that answered with it, by RFC 3986 §5.2.
     * {@code base} is a request URL, so it has a host and a path, which may be empty.
     *
     * @return the absolute URL, or {@code null} when the value is not a URL or the result has no
     *     host
     */
    static @Nullable URI resolve(URI base, String location) {
        try {
            URI ref = new URI(location);
            if (ref.isOpaque()) {
                return null;
            }
            String refPath = ref.getRawPath();
            String basePath = base.getRawPath();
            String scheme;
            String authority;
            String path;
            String query;
            if (ref.getScheme() != null) {
                scheme = ref.getScheme();
                authority = ref.getRawAuthority();
                path = removeDotSegments(refPath);
                query = ref.getRawQuery();
            } else {
                scheme = base.getScheme();
                if (ref.getRawAuthority() != null) {
                    authority = ref.getRawAuthority();
                    path = removeDotSegments(refPath);
                    query = ref.getRawQuery();
                } else {
                    authority = base.getRawAuthority();
                    if (refPath.isEmpty()) {
                        path = basePath;
                        query = ref.getRawQuery() != null ? ref.getRawQuery() : base.getRawQuery();
                    } else {
                        path = removeDotSegments(refPath.startsWith("/") ? refPath : merge(base, basePath, refPath));
                        query = ref.getRawQuery();
                    }
                }
            }
            if (scheme == null || authority == null) {
                return null;
            }
            URI resolved = new URI(scheme + "://" + authority + path
                    + (query == null ? "" : "?" + query)
                    + (ref.getRawFragment() == null ? "" : "#" + ref.getRawFragment()));
            return resolved.getHost() == null ? null : resolved;
        } catch (java.net.URISyntaxException e) {
            return null;
        }
    }

    /** RFC 3986 §5.2.3. */
    private static String merge(URI base, String basePath, String refPath) {
        if (base.getRawAuthority() != null && basePath.isEmpty()) {
            return "/" + refPath;
        }
        return basePath.substring(0, basePath.lastIndexOf('/') + 1) + refPath;
    }

    /** RFC 3986 §5.2.4. Only the literal segments {@code .} and {@code ..} are removed. */
    static String removeDotSegments(String path) {
        String in = path;
        StringBuilder out = new StringBuilder();
        while (!in.isEmpty()) {
            if (in.startsWith("../")) {
                in = in.substring(3);
            } else if (in.startsWith("./")) {
                in = in.substring(2);
            } else if (in.startsWith("/./")) {
                in = in.substring(2);
            } else if (in.equals("/.")) {
                in = "/";
            } else if (in.startsWith("/../")) {
                in = in.substring(3);
                out.setLength(Math.max(out.lastIndexOf("/"), 0));
            } else if (in.equals("/..")) {
                in = "/";
                out.setLength(Math.max(out.lastIndexOf("/"), 0));
            } else if (in.equals(".") || in.equals("..")) {
                in = "";
            } else {
                int next = in.indexOf('/', in.startsWith("/") ? 1 : 0);
                int end = next < 0 ? in.length() : next;
                out.append(in, 0, end);
                in = in.substring(end);
            }
        }
        return out.toString();
    }

    private static URI withRawQuery(URI uri, @Nullable String rawQuery) {
        return URI.create(uri.getScheme() + "://" + uri.getRawAuthority()
                + uri.getRawPath()
                + (rawQuery == null ? "" : "?" + rawQuery)
                + (uri.getRawFragment() == null ? "" : "#" + uri.getRawFragment()));
    }

    /** The form-decoded name of a raw query parameter, or the name as written when it has a malformed escape. */
    private static String formDecodedName(String parameter) {
        int eq = parameter.indexOf('=');
        String rawName = eq < 0 ? parameter : parameter.substring(0, eq);
        try {
            return URLDecoder.decode(rawName, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return rawName;
        }
    }

    /** The byte a {@code %XX} escape at {@code i} encodes, or -1 when there is no valid escape. */
    private static int escapedByte(String s, int i) {
        if (i + 2 >= s.length()) {
            return -1;
        }
        int hi = hexDigit(s.charAt(i + 1));
        int lo = hexDigit(s.charAt(i + 2));
        return hi < 0 || lo < 0 ? -1 : hi * 16 + lo;
    }

    private static int hexDigit(char c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        char lower = Ascii.lower(c);
        return lower >= 'a' && lower <= 'f' ? lower - 'a' + 10 : -1;
    }

    private static boolean isUnreserved(int c) {
        return c >= 'a' && c <= 'z'
                || c >= 'A' && c <= 'Z'
                || c >= '0' && c <= '9'
                || c == '-'
                || c == '.'
                || c == '_'
                || c == '~';
    }
}
