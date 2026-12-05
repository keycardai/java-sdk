package ai.keycard.oauth;

import static ai.keycard.oauth.CredentialPlacement.fail;
import static ai.keycard.oauth.CredentialPlacement.lower;

import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.BiPredicate;
import java.util.function.Consumer;
import java.util.function.Function;
import org.jspecify.annotations.Nullable;

final class CredentialTransport implements KeycardHttpTransport {
    private static final Set<Integer> REDIRECTS = Set.of(301, 302, 303, 307, 308);
    private static final Set<String> BODY_HEADERS =
            Set.of("content-encoding", "content-language", "content-location", "content-type", "content-length");
    private final KeycardHttpTransport transport;
    private final List<CredentialPlacement.Field> placement;
    private final URI origin;
    private final String tokenType;
    private final BiPredicate<URI, URI> allowRedirect;

    CredentialTransport(
            KeycardHttpTransport transport,
            List<CredentialPlacement.Field> placement,
            URI origin,
            String tokenType,
            BiPredicate<URI, URI> allowRedirect) {
        this.transport = transport;
        this.placement = placement;
        this.origin = origin;
        this.tokenType = tokenType;
        this.allowRedirect = allowRedirect;
    }

    @Override
    public TransportResponse send(TransportRequest request) {
        return send(request, transport::send);
    }

    @Override
    public TransportResponse sendUnbounded(TransportRequest request) {
        return send(request, transport::sendUnbounded);
    }

    @Override
    public TransportResponse sendWithLimit(TransportRequest request, int limit) {
        return send(request, wire -> transport.sendWithLimit(wire, limit));
    }

    @Override
    public TransportResponse sendWithLimit(TransportRequest request, int limit, Consumer<TransportResponse> inspect) {
        return send(
                request,
                wire -> transport.sendWithLimit(wire, limit, response -> {
                    if (!redirects(response)) {
                        inspect.accept(response);
                    }
                }));
    }

    @Override
    public void requireRedirectsDisabled() {
        throw new ConfigurationException("this transport follows checked redirects");
    }

    private TransportResponse send(TransportRequest original, Function<TransportRequest, TransportResponse> sender) {
        TransportRequest request = original;
        for (int hop = 0; ; hop++) {
            boolean onOrigin = sameOrigin(origin, request.uri());
            TransportRequest wire = onOrigin ? update(request, true) : request;
            TransportResponse response;
            try {
                response = sender.apply(wire);
            } catch (RuntimeException error) {
                if (!onOrigin || error instanceof ResponseBodyTooLargeException) {
                    throw error;
                }
                throw new NetworkException("credential placement: HTTP request failed", null);
            }
            String location = response.header("location");
            if (!REDIRECTS.contains(response.status()) || location == null) {
                return response;
            }
            URI target = redirectTarget(wire.uri(), location, hop);
            request = redirected(request, target, response.status());
        }
    }

    private static boolean redirects(TransportResponse response) {
        return REDIRECTS.contains(response.status()) && response.header("location") != null;
    }

    private URI redirectTarget(URI from, String location, int hop) {
        URI target;
        try {
            target = from.resolve(location);
        } catch (IllegalArgumentException exception) {
            throw fail("redirect_refused", tokenType, "invalid redirect location");
        }
        if (hop >= 20 || !allowed(from, target) || !isHttp(target) || target.getUserInfo() != null) {
            throw fail(
                    "redirect_refused",
                    tokenType,
                    "redirect to " + Objects.toString(target.getHost(), "invalid host") + " refused");
        }
        return target;
    }

    private boolean allowed(URI from, URI target) {
        try {
            return allowRedirect.test(from, target);
        } catch (RuntimeException error) {
            return false;
        }
    }

    private TransportRequest redirected(TransportRequest prior, URI target, int status) {
        boolean postToGet = (status == 301 || status == 302) && prior.method().equals("POST");
        boolean seeOther = status == 303 && !prior.method().equals("HEAD");
        boolean dropBody = postToGet || seeOther;
        Map<String, String> headers = new LinkedHashMap<>(prior.headers());
        boolean crossOrigin = !sameOrigin(prior.uri(), target);
        if (crossOrigin) {
            remove(headers, Set.of("authorization", "cookie"));
        }
        if (dropBody) {
            remove(headers, BODY_HEADERS);
        }
        TransportRequest request = new TransportRequest(
                dropBody ? "GET" : prior.method(), target, headers, dropBody ? null : prior.body(), prior.timeout());
        return crossOrigin && !sameOrigin(origin, target) ? update(request, false) : request;
    }

    private TransportRequest update(TransportRequest request, boolean add) {
        Map<String, String> headers = new LinkedHashMap<>(request.headers());
        if (add) {
            remove(headers, Set.of("authorization"));
        }
        List<CredentialPlacement.Field> query =
                placement.stream().filter(field -> field.in().equals("query")).toList();
        URI uri = query.isEmpty() ? request.uri() : updateQuery(request.uri(), query, add);
        for (CredentialPlacement.Field field : placement) {
            if (field.in().equals("header")) {
                remove(headers, Set.of(lower(field.name())));
                if (add) {
                    headers.put(field.name(), field.value());
                }
            } else if (field.in().equals("cookie")) {
                updateCookie(headers, field, add);
            }
        }
        return new TransportRequest(request.method(), uri, headers, request.body(), request.timeout());
    }

    private static URI updateQuery(URI uri, List<CredentialPlacement.Field> fields, boolean add) {
        List<String> kept = new ArrayList<>();
        if (uri.getRawQuery() != null && !uri.getRawQuery().isEmpty()) {
            for (String part : uri.getRawQuery().split("&", -1)) {
                if (fields.stream().noneMatch(field -> field.name().equals(decodedName(part)))) {
                    kept.add(part);
                }
            }
        }
        if (add) {
            fields.forEach(field -> kept.add(encode(field.name()) + "=" + encode(field.value())));
        }
        String full = uri.toString();
        int delimiter = full.indexOf('#');
        String fragment = delimiter < 0 ? "" : full.substring(delimiter);
        String base = delimiter < 0 ? full : full.substring(0, delimiter);
        delimiter = base.indexOf('?');
        if (delimiter >= 0) {
            base = base.substring(0, delimiter);
        }
        return URI.create(base + (kept.isEmpty() ? "" : "?" + String.join("&", kept)) + fragment);
    }

    private static @Nullable String decodedName(String part) {
        int equals = part.indexOf('=');
        String name = equals < 0 ? part : part.substring(0, equals);
        try {
            return URLDecoder.decode(name, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException error) {
            return null;
        }
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static void updateCookie(Map<String, String> headers, CredentialPlacement.Field field, boolean add) {
        List<String> cookies = new ArrayList<>();
        headers.forEach((name, line) -> {
            if (name.equalsIgnoreCase("cookie")) {
                for (String part : line.split(";")) {
                    int equals = part.indexOf('=');
                    String cookieName = equals < 0 ? part : part.substring(0, equals);
                    if (!part.isBlank() && !cookieName.trim().equals(field.name())) {
                        cookies.add(part);
                    }
                }
            }
        });
        remove(headers, Set.of("cookie"));
        if (add) {
            cookies.add(" " + field.name() + "=" + field.value());
        }
        if (!cookies.isEmpty()) {
            headers.put("Cookie", String.join(";", cookies).stripLeading());
        }
    }

    private static void remove(Map<String, String> headers, Set<String> names) {
        headers.keySet().removeIf(name -> names.contains(lower(name)));
    }

    static boolean validOrigin(URI uri) {
        if (!isHttp(uri)) {
            return false;
        }
        String host = lower(uri.getHost());
        return "https".equalsIgnoreCase(uri.getScheme())
                || host.equals("localhost")
                || host.equals("[::1]")
                || host.matches("127(?:\\.(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}");
    }

    static boolean sameOrigin(URI left, URI right) {
        return left.getHost() != null
                && right.getHost() != null
                && left.getScheme() != null
                && left.getScheme().equalsIgnoreCase(right.getScheme())
                && left.getHost().equalsIgnoreCase(right.getHost())
                && port(left) == port(right);
    }

    private static boolean isHttp(URI uri) {
        return uri.getHost() != null
                && ("https".equalsIgnoreCase(uri.getScheme()) || "http".equalsIgnoreCase(uri.getScheme()));
    }

    private static int port(URI uri) {
        if (uri.getPort() >= 0) {
            return uri.getPort();
        }
        if ("https".equalsIgnoreCase(uri.getScheme())) {
            return 443;
        }
        return "http".equalsIgnoreCase(uri.getScheme()) ? 80 : -1;
    }
}
