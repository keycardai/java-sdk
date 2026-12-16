package ai.keycard.oauth;

import ai.keycard.oauth.CredentialPlacementException.Reason;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.Authenticator;
import java.net.ConnectException;
import java.net.CookieHandler;
import java.net.ProxySelector;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandler;
import java.net.http.HttpResponse.BodySubscriber;
import java.net.http.HttpResponse.BodySubscribers;
import java.net.http.HttpResponse.PushPromiseHandler;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.Executor;
import java.util.concurrent.Flow;
import java.util.function.BiPredicate;
import java.util.function.Predicate;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import org.jspecify.annotations.Nullable;

/**
 * The client {@link AccessContext#httpClient()} returns. It sends each hop through a base client
 * that does not follow redirects, and runs the redirect loop itself to check every hop. The rules
 * are on {@link AccessContext#httpClient()}.
 */
final class CredentialHttpClient extends HttpClient {

    static final int MAX_REDIRECTS = 10;

    private static final Set<Integer> REDIRECT_STATUSES = Set.of(301, 302, 303, 307, 308);

    private final AccessContext context;
    private final HttpClient base;
    private final Predicate<String> allowHeader;
    private final BiPredicate<URI, URI> allowRedirect;

    CredentialHttpClient(
            AccessContext context,
            HttpClient base,
            Predicate<String> allowHeader,
            BiPredicate<URI, URI> allowRedirect) {
        if (base.followRedirects() != Redirect.NEVER) {
            throw new ConfigurationException(
                    "the base HttpClient follows redirects; it must use HttpClient.Redirect.NEVER so this client"
                            + " checks each hop");
        }
        if (base.cookieHandler().isPresent()) {
            throw new ConfigurationException("the base HttpClient must not have a cookie handler");
        }
        if (base.authenticator().isPresent()) {
            throw new ConfigurationException("the base HttpClient must not have an authenticator");
        }
        this.context = context;
        this.base = base;
        this.allowHeader = allowHeader;
        this.allowRedirect = allowRedirect;
    }

    @Override
    public <T> HttpResponse<T> send(HttpRequest request, BodyHandler<T> handler)
            throws IOException, InterruptedException {
        Exchange<T> exchange = new Exchange<>(request, handler);
        HttpRequest hop = exchange.first();
        while (true) {
            HttpResponse<T> response;
            try {
                response = base.send(hop, exchange.handler(hop));
            } catch (IOException e) {
                throw exchange.scrub(e);
            } catch (RuntimeException e) {
                throw exchange.scrub(e);
            }
            HttpRequest next = exchange.next(response);
            if (next == null) {
                return exchange.finish(response);
            }
            hop = next;
        }
    }

    @Override
    public <T> CompletableFuture<HttpResponse<T>> sendAsync(HttpRequest request, BodyHandler<T> handler) {
        return sendAsync(request, handler, null);
    }

    @Override
    public <T> CompletableFuture<HttpResponse<T>> sendAsync(
            HttpRequest request, BodyHandler<T> handler, @Nullable PushPromiseHandler<T> pushPromiseHandler) {
        Exchange<T> exchange;
        HttpRequest first;
        try {
            exchange = new Exchange<>(request, handler);
            first = exchange.first();
        } catch (RuntimeException e) {
            return CompletableFuture.failedFuture(e);
        }
        CompletableFuture<HttpResponse<T>> result = new CompletableFuture<>();
        result.whenComplete((response, failure) -> {
            if (result.isCancelled()) {
                exchange.cancel();
            }
        });
        sendAsync(exchange, first, pushPromiseHandler, result);
        return result;
    }

    /**
     * Sends one hop and completes {@code result} from its response, or sends the next hop. Once
     * {@code result} is cancelled, the hop in flight is cancelled and no further hop is sent.
     */
    private <T> void sendAsync(
            Exchange<T> exchange,
            HttpRequest hop,
            @Nullable PushPromiseHandler<T> pushPromiseHandler,
            CompletableFuture<HttpResponse<T>> result) {
        if (exchange.cancelled()) {
            return;
        }
        CompletableFuture<HttpResponse<T>> sent;
        try {
            sent = pushPromiseHandler == null
                    ? base.sendAsync(hop, exchange.handler(hop))
                    : base.sendAsync(hop, exchange.handler(hop), exchange.pushPromiseHandler(hop, pushPromiseHandler));
        } catch (RuntimeException e) {
            result.completeExceptionally(exchange.scrub(e));
            return;
        }
        exchange.inFlight(sent);
        sent.whenComplete((response, failure) -> {
            if (failure != null) {
                Throwable cause = failure instanceof CompletionException && failure.getCause() != null
                        ? failure.getCause()
                        : failure;
                result.completeExceptionally(
                        cause instanceof IOException io
                                ? exchange.scrub(io)
                                : cause instanceof RuntimeException unchecked ? exchange.scrub(unchecked) : cause);
                return;
            }
            if (exchange.cancelled()) {
                return;
            }
            try {
                HttpRequest next = exchange.next(response);
                if (next == null) {
                    result.complete(exchange.finish(response));
                } else {
                    sendAsync(exchange, next, pushPromiseHandler, result);
                }
            } catch (RuntimeException e) {
                result.completeExceptionally(e);
            }
        });
    }

    @Override
    public Optional<CookieHandler> cookieHandler() {
        return base.cookieHandler();
    }

    @Override
    public Optional<Duration> connectTimeout() {
        return base.connectTimeout();
    }

    /** This client follows redirects itself, by the rules on {@link AccessContext#httpClient()}. */
    @Override
    public Redirect followRedirects() {
        return Redirect.NORMAL;
    }

    @Override
    public Optional<ProxySelector> proxy() {
        return base.proxy();
    }

    @Override
    public SSLContext sslContext() {
        return base.sslContext();
    }

    @Override
    public SSLParameters sslParameters() {
        return base.sslParameters();
    }

    @Override
    public Optional<Authenticator> authenticator() {
        return base.authenticator();
    }

    @Override
    public Version version() {
        return base.version();
    }

    @Override
    public Optional<Executor> executor() {
        return base.executor();
    }

    @Override
    public String toString() {
        return "CredentialHttpClient[" + context + "]";
    }

    private static boolean isRedirect(int status) {
        return REDIRECT_STATUSES.contains(status);
    }

    /**
     * The rule of {@link Redirect#NORMAL}: follow when the scheme stays the same or becomes {@code
     * https}. A redirect from {@code https} to {@code http}, or to any other scheme, is returned.
     */
    private static boolean followable(URI from, URI to) {
        return Ascii.equalsIgnoreCase(to.getScheme(), from.getScheme())
                || Ascii.equalsIgnoreCase(to.getScheme(), "https");
    }

    /**
     * One request and its redirect chain. Used by one thread at a time: the sync loop, or the async
     * chain where each stage runs after the one before. The exception is {@link #cancel}, which
     * any thread can call.
     */
    private final class Exchange<T> {

        private final HttpRequest original;
        private final BodyHandler<T> handler;

        /** The resource the first request falls under, or {@code null} when it falls under none. */
        private @Nullable String resource;

        /** Whether the hop being sent has the credential. Once false, it stays false. */
        private boolean credentialed;

        private @Nullable String tokenType;
        private final Set<String> headerNames = new TreeSet<>(Ascii.CASE_INSENSITIVE_ORDER);
        private final Set<String> queryNames = new LinkedHashSet<>();
        private final Set<String> cookieNames = new LinkedHashSet<>();
        private final Set<String> secrets = new LinkedHashSet<>();
        private final List<HttpResponse<T>> previous = new ArrayList<>();
        private int redirects;
        private HttpRequest current;

        /** The caller's subscriber for the body of the last redirect handed to it, if any. */
        private @Nullable Cancellable<T> redirectBody;

        /** The base client's future for the hop being sent by {@code sendAsync}. */
        private @Nullable CompletableFuture<?> inFlight;

        private boolean cancelled;

        Exchange(HttpRequest original, BodyHandler<T> handler) {
            this.original = Objects.requireNonNull(original, "request");
            this.handler = Objects.requireNonNull(handler, "handler");
            this.current = original;
        }

        HttpRequest first() {
            current = prepare(original, true);
            return current;
        }

        synchronized boolean cancelled() {
            return cancelled;
        }

        /** Records the hop being sent. If the exchange is already cancelled, cancels the hop. */
        void inFlight(CompletableFuture<?> sent) {
            boolean cancel;
            synchronized (this) {
                inFlight = sent;
                cancel = cancelled;
            }
            if (cancel) {
                sent.cancel(true);
            }
        }

        /**
         * Cancels the hop in flight and stops the chain from sending another hop. The JDK client
         * cancels the HTTP exchange of a cancelled future.
         */
        void cancel() {
            CompletableFuture<?> sent;
            synchronized (this) {
                cancelled = true;
                sent = inFlight;
            }
            if (sent != null) {
                sent.cancel(true);
            }
        }

        /**
         * Discards the body of a response the client follows, and hands any other to the caller's
         * handler with the placed query parameters removed from {@code Location}. The body of a
         * redirect handed to the caller is cancelled if {@link #next} then refuses it.
         */
        BodyHandler<T> handler(HttpRequest hop) {
            return info -> {
                redirectBody = null;
                boolean redirect = isRedirect(info.statusCode());
                if (redirect) {
                    Optional<String> location = info.headers().firstValue("Location");
                    URI target =
                            location.map(l -> RequestUris.resolve(hop.uri(), l)).orElse(null);
                    if (target != null && followable(hop.uri(), target)) {
                        return BodySubscribers.<T>replacing(null);
                    }
                }
                HttpHeaders headers = sanitize(info.headers());
                BodySubscriber<T> body = handler.apply(new Info(info, headers));
                if (!redirect) {
                    return body;
                }
                Cancellable<T> cancellable = new Cancellable<>(body);
                redirectBody = cancellable;
                return cancellable;
            };
        }

        /** The caller's push promise handler, given the hop without the placed fields. */
        PushPromiseHandler<T> pushPromiseHandler(HttpRequest hop, PushPromiseHandler<T> pushPromiseHandler) {
            HttpRequest initiating = strip(hop);
            return (ignored, push, acceptor) -> pushPromiseHandler.applyPushPromise(initiating, push, acceptor);
        }

        /**
         * The next hop for a response, or {@code null} when the response is the last. Before it
         * throws, it cancels the body of a redirect handed to the caller's handler.
         *
         * @throws CredentialPlacementException when a rule refuses the redirect
         */
        @Nullable
        HttpRequest next(HttpResponse<T> response) {
            try {
                return nextHop(response);
            } catch (RuntimeException e) {
                Cancellable<T> body = redirectBody;
                if (body != null) {
                    body.cancel();
                }
                throw e;
            }
        }

        private @Nullable HttpRequest nextHop(HttpResponse<T> response) {
            if (!isRedirect(response.statusCode())) {
                return null;
            }
            Optional<String> location = response.headers().firstValue("Location");
            URI from = current.uri();
            URI target = location.map(l -> RequestUris.resolve(from, l)).orElse(null);
            if (target == null) {
                return null;
            }
            target = RequestUris.withoutQueryParameters(target, queryNames);
            if (credentialed && !allowRedirect.test(RequestUris.withoutQueryParameters(from, queryNames), target)) {
                throw new CredentialPlacementException(
                        Reason.REDIRECT_REFUSED,
                        tokenType,
                        "the redirect to " + RequestUris.displayOrigin(target) + " is not allowed");
            }
            if (!followable(from, target)) {
                return null;
            }
            if (redirects == MAX_REDIRECTS) {
                throw new CredentialPlacementException(
                        Reason.TOO_MANY_REDIRECTS, tokenType, "stopped after " + MAX_REDIRECTS + " redirects");
            }
            redirects++;
            previous.add(response);
            current = prepare(redirect(current, response.statusCode(), target), false);
            return current;
        }

        /**
         * The request for one hop: the credential applied, or every placed field removed.
         *
         * @throws CredentialPlacementException when a rule refuses the hop
         * @throws ResourceAccessException when {@link AccessContext#access(String)} throws, or a
         *     context-wide error is set
         */
        private HttpRequest prepare(HttpRequest hop, boolean first) {
            URI uri = hop.uri();
            context.requireNoGlobalError(uri);
            if (RequestUris.hasDotSegment(uri)) {
                throw new CredentialPlacementException(
                        Reason.INVALID_PATH, tokenType, "the request path has a \".\" or \"..\" segment");
            }
            AccessContext.Route route = context.route(uri);
            if (first) {
                resource = route == null ? null : route.resource();
                credentialed = route != null;
            } else {
                credentialed = credentialed && route != null && route.resource().equals(resource);
            }
            if (resource == null) {
                return hop;
            }
            if (!credentialed || route == null) {
                return strip(hop);
            }
            TokenResponse token = context.access(route.resource());
            tokenType = token.tokenType();
            if (!RequestUris.validOrigin(route.uri())) {
                throw new CredentialPlacementException(
                        Reason.INVALID_ORIGIN,
                        tokenType,
                        "the resource " + RequestUris.displayOrigin(route.uri())
                                + " is an http URL whose host is not loopback");
            }
            TokenPresentation presentation = TokenPresentation.of(token, allowHeader);
            headerNames.addAll(presentation.headers().keySet());
            queryNames.addAll(presentation.query().keySet());
            cookieNames.addAll(presentation.cookies().keySet());
            for (Map<String, String> fields :
                    List.of(presentation.headers(), presentation.query(), presentation.cookies())) {
                for (String value : fields.values()) {
                    addSecret(value);
                    int space = value.indexOf(' ');
                    if (space >= 0) {
                        addSecret(value.substring(space + 1));
                    }
                }
            }
            return apply(first ? hop : strip(hop), presentation, first);
        }

        /**
         * Applies the credential by credential-placement.md, Applying to a request. The caller's
         * {@code Authorization} header is removed from the first hop. A later hop comes in with
         * every earlier placed field removed, so it holds only the current token.
         */
        private HttpRequest apply(HttpRequest hop, TokenPresentation presentation, boolean first) {
            URI uri = RequestUris.withoutQueryParameters(
                    hop.uri(), presentation.query().keySet());
            for (Map.Entry<String, String> field : presentation.query().entrySet()) {
                uri = RequestUris.withQueryParameter(uri, field.getKey(), field.getValue());
            }
            boolean setsCookie = !presentation.cookies().isEmpty();
            HttpRequest.Builder builder = HttpRequest.newBuilder(
                            hop,
                            (name, value) -> !(first && Ascii.equalsIgnoreCase(name, "Authorization"))
                                    && !presentation.headers().containsKey(name)
                                    && !(setsCookie && Ascii.equalsIgnoreCase(name, "Cookie")))
                    .uri(uri);
            for (Map.Entry<String, String> field : presentation.headers().entrySet()) {
                setHeader(builder, field.getKey(), field.getValue());
            }
            if (setsCookie) {
                List<String> cookies =
                        cookiesWithout(hop, presentation.cookies().keySet());
                presentation.cookies().forEach((name, value) -> cookies.add(name + "=" + value));
                setHeader(builder, "Cookie", String.join("; ", cookies));
            }
            return builder.build();
        }

        /** Removes every header, query parameter and cookie that has the name of a placed field. */
        private HttpRequest strip(HttpRequest hop) {
            boolean rewritesCookie =
                    !cookieNames.isEmpty() && hop.headers().firstValue("Cookie").isPresent();
            HttpRequest.Builder builder = HttpRequest.newBuilder(
                            hop,
                            (name, value) -> !headerNames.contains(name)
                                    && !(rewritesCookie && Ascii.equalsIgnoreCase(name, "Cookie")))
                    .uri(RequestUris.withoutQueryParameters(hop.uri(), queryNames));
            if (rewritesCookie) {
                List<String> cookies = cookiesWithout(hop, cookieNames);
                if (!cookies.isEmpty()) {
                    builder.setHeader("Cookie", String.join("; ", cookies));
                }
            }
            return builder.build();
        }

        private void setHeader(HttpRequest.Builder builder, String name, String value) {
            try {
                builder.setHeader(name, value);
            } catch (IllegalArgumentException e) {
                throw new CredentialPlacementException(
                        Reason.INVALID_METHOD,
                        tokenType,
                        "the JDK HttpClient does not let a request set header " + name);
            }
        }

        /**
         * The hop a redirect leads to. The method changes as in the JDK client's redirect filter: a
         * 303 becomes a GET, and a 301 or 302 from a POST becomes a GET. Every hop has its
         * {@code Authorization} headers removed. A hop to another origin also has its
         * {@code Cookie} headers removed.
         */
        private HttpRequest redirect(HttpRequest from, int status, URI target) {
            boolean toGet = status == 303
                    || ((status == 301 || status == 302) && from.method().equals("POST"));
            boolean crossOrigin = !Objects.equals(RequestUris.origin(from.uri()), RequestUris.origin(target));
            HttpRequest.Builder builder = HttpRequest.newBuilder(
                            from,
                            (name, value) -> !Ascii.equalsIgnoreCase(name, "Authorization")
                                    && !(crossOrigin && Ascii.equalsIgnoreCase(name, "Cookie")))
                    .uri(target);
            if (toGet) {
                builder.GET();
            }
            return builder.build();
        }

        /** The response the caller gets, with the placed fields left out of what it shows. */
        HttpResponse<T> finish(HttpResponse<T> response) {
            if (resource == null && previous.isEmpty()) {
                return response;
            }
            HttpResponse<T> prior = null;
            for (HttpResponse<T> hop : previous) {
                prior = new Response<>(hop, strip(hop.request()), sanitize(hop), prior);
            }
            return new Response<>(response, strip(response.request()), sanitize(response), prior);
        }

        /** Records a placed value. Placement never returns an empty one. */
        private void addSecret(String value) {
            secrets.add(value);
            secrets.add(URLEncoder.encode(value, StandardCharsets.UTF_8));
        }

        private HttpHeaders sanitize(HttpResponse<T> response) {
            return sanitize(response.headers());
        }

        /**
         * Response headers with the placed query parameters removed from {@code Location}, whether
         * or not it parses as a URI.
         */
        private HttpHeaders sanitize(HttpHeaders responseHeaders) {
            Optional<String> location = responseHeaders.firstValue("Location");
            if (queryNames.isEmpty() || location.isEmpty()) {
                return responseHeaders;
            }
            Map<String, List<String>> headers = new LinkedHashMap<>(responseHeaders.map());
            headers.keySet().removeIf(name -> Ascii.equalsIgnoreCase(name, "Location"));
            headers.put("Location", List.of(RequestUris.withoutQueryParameters(location.get(), queryNames)));
            return HttpHeaders.of(headers, (name, value) -> true);
        }

        /**
         * Returns the I/O failure unchanged unless a message in its cause chain holds a secret or
         * the hop's URL. Then it returns an exception of the same type, without a cause, whose
         * message names only the origin.
         */
        IOException scrub(IOException e) {
            String message = withheld(e);
            if (message == null) {
                return e;
            }
            IOException clean = e instanceof HttpConnectTimeoutException
                    ? new HttpConnectTimeoutException(message)
                    : e instanceof HttpTimeoutException
                            ? new HttpTimeoutException(message)
                            : e instanceof ConnectException ? new ConnectException(message) : new IOException(message);
            clean.setStackTrace(e.getStackTrace());
            return clean;
        }

        /**
         * Returns the unchecked failure unchanged unless a message in its cause chain holds a
         * secret or the hop's URL. Then it returns an exception whose message names only the
         * origin: an {@link UncheckedIOException} around its scrubbed cause, an {@link
         * IllegalArgumentException} or {@link IllegalStateException} without a cause, or a plain
         * {@link RuntimeException} without a cause for any other type.
         */
        RuntimeException scrub(RuntimeException e) {
            String message = withheld(e);
            if (message == null) {
                return e;
            }
            RuntimeException clean = e instanceof UncheckedIOException unchecked
                    ? new UncheckedIOException(message, scrub(unchecked.getCause()))
                    : e instanceof IllegalArgumentException
                            ? new IllegalArgumentException(message)
                            : e instanceof IllegalStateException
                                    ? new IllegalStateException(message)
                                    : new RuntimeException(message);
            clean.setStackTrace(e.getStackTrace());
            return clean;
        }

        /**
         * The message that replaces {@code e} when a message in its cause chain holds a secret or
         * the hop's URL, or null when none does.
         */
        private @Nullable String withheld(Throwable e) {
            String url = current.uri().toString();
            for (Throwable t = e; t != null; t = t.getCause()) {
                if (leaks(t.getMessage(), url)) {
                    return "the request to " + RequestUris.displayOrigin(current.uri())
                            + " failed; the error message is withheld because it held the credential";
                }
            }
            return null;
        }

        private boolean leaks(@Nullable String message, String url) {
            if (message == null) {
                return false;
            }
            if (!queryNames.isEmpty() && message.contains(url)) {
                return true;
            }
            for (String secret : secrets) {
                if (message.contains(secret)) {
                    return true;
                }
            }
            return false;
        }
    }

    /** The cookies on a request, in order, without the ones named. */
    private static List<String> cookiesWithout(HttpRequest request, Set<String> names) {
        List<String> kept = new ArrayList<>();
        for (String header : request.headers().allValues("Cookie")) {
            for (String pair : header.split(";", -1)) {
                String trimmed = pair.strip();
                if (trimmed.isEmpty()) {
                    continue;
                }
                int eq = trimmed.indexOf('=');
                if (!names.contains(eq < 0 ? trimmed : trimmed.substring(0, eq))) {
                    kept.add(trimmed);
                }
            }
        }
        return kept;
    }

    /**
     * The caller's body subscriber, which this client can cancel. Cancelling the subscription stops
     * the body and releases the connection, for any body type.
     */
    private static final class Cancellable<T> implements BodySubscriber<T> {

        private final BodySubscriber<T> body;
        private Flow.@Nullable Subscription subscription;
        private boolean cancelled;

        Cancellable(BodySubscriber<T> body) {
            this.body = body;
        }

        @Override
        public CompletionStage<T> getBody() {
            return body.getBody();
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            boolean cancel;
            synchronized (this) {
                this.subscription = subscription;
                cancel = cancelled;
            }
            body.onSubscribe(subscription);
            if (cancel) {
                subscription.cancel();
            }
        }

        @Override
        public void onNext(List<ByteBuffer> item) {
            body.onNext(item);
        }

        @Override
        public void onError(Throwable throwable) {
            body.onError(throwable);
        }

        @Override
        public void onComplete() {
            body.onComplete();
        }

        /** Cancels the subscription now, or when it arrives. */
        void cancel() {
            Flow.Subscription current;
            synchronized (this) {
                cancelled = true;
                current = subscription;
            }
            if (current != null) {
                current.cancel();
            }
        }
    }

    /** Response information with its headers replaced. */
    private record Info(HttpResponse.ResponseInfo info, HttpHeaders headers) implements HttpResponse.ResponseInfo {

        @Override
        public int statusCode() {
            return info.statusCode();
        }

        @Override
        public HttpClient.Version version() {
            return info.version();
        }
    }

    /** A response whose request, URL, headers and earlier responses leave out the placed fields. */
    private static final class Response<T> implements HttpResponse<T> {

        private final HttpResponse<T> response;
        private final HttpRequest request;
        private final HttpHeaders headers;
        private final @Nullable HttpResponse<T> previous;

        Response(
                HttpResponse<T> response,
                HttpRequest request,
                HttpHeaders headers,
                @Nullable HttpResponse<T> previous) {
            this.response = response;
            this.request = request;
            this.headers = headers;
            this.previous = previous;
        }

        @Override
        public int statusCode() {
            return response.statusCode();
        }

        @Override
        public HttpRequest request() {
            return request;
        }

        @Override
        public Optional<HttpResponse<T>> previousResponse() {
            return Optional.ofNullable(previous);
        }

        @Override
        public HttpHeaders headers() {
            return headers;
        }

        @Override
        public T body() {
            return response.body();
        }

        @Override
        public Optional<SSLSession> sslSession() {
            return response.sslSession();
        }

        @Override
        public URI uri() {
            return request.uri();
        }

        @Override
        public HttpClient.Version version() {
            return response.version();
        }

        @Override
        public String toString() {
            return "(" + request.method() + " " + request.uri() + ") " + response.statusCode();
        }
    }
}
