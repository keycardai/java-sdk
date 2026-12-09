package ai.keycard.oauth.conformance;

import java.io.IOException;
import java.net.Authenticator;
import java.net.CookieHandler;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandler;
import java.net.http.HttpResponse.BodySubscriber;
import java.net.http.HttpResponse.PushPromiseHandler;
import java.net.http.HttpResponse.ResponseInfo;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executor;
import java.util.concurrent.Flow;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import org.jspecify.annotations.Nullable;

/**
 * A base {@link HttpClient} that answers each request from a script and records what it was sent.
 * {@code sendAsync} with a push promise handler offers it one push for {@code /pushed}.
 * It runs the caller's body handler, so the client under test sees the same calls as from the JDK
 * client, without a network. The rows use hosts such as {@code api.example} that do not resolve.
 */
final class ScriptedHttpClient extends HttpClient {

    /** One scripted answer. */
    record Reply(int status, Map<String, List<String>> headers, String body) {

        static Reply ok() {
            return new Reply(200, Map.of(), "ok");
        }

        static Reply redirect(String location) {
            return new Reply(302, Map.of("Location", List.of(location)), "moved");
        }
    }

    /**
     * A hop {@code sendAsync} has not answered yet. {@code future} is what {@code sendAsync}
     * returned; {@code answer} completes it with the scripted reply.
     */
    record Held(CompletableFuture<?> future, Runnable answer) {}

    /** How {@code sendAsync} answers. */
    enum Async {
        /** At once. */
        IMMEDIATE,
        /**
         * At once, through a dependent stage. A failure arrives wrapped in {@link
         * java.util.concurrent.CompletionException}, as it can from the JDK client.
         */
        DEPENDENT,
        /** At once. An unchecked failure is thrown from {@code sendAsync} instead of failing the future. */
        THROWING,
        /** When the test runs {@link Held#answer()}. Cancelling the future cancels the hop. */
        HELD,
        /** When the test runs {@link Held#answer()}. Cancelling the future has no effect. */
        HELD_UNCANCELLABLE
    }

    /** Answers one request, or throws the exception of a failure. */
    @FunctionalInterface
    interface Script {
        Reply answer(HttpRequest request) throws IOException;
    }

    private final Script script;
    private final Redirect redirect;
    private final List<HttpRequest> requests = new CopyOnWriteArrayList<>();
    private final AtomicInteger cancels = new AtomicInteger();
    private final List<Held> held = new CopyOnWriteArrayList<>();
    private Async async = Async.IMMEDIATE;

    ScriptedHttpClient(Script script) {
        this(script, Redirect.NEVER);
    }

    ScriptedHttpClient(Script script, Redirect redirect) {
        this.script = script;
        this.redirect = redirect;
    }

    /** A client that answers 200 to every request. */
    static ScriptedHttpClient ok() {
        return new ScriptedHttpClient(request -> Reply.ok());
    }

    /** Makes {@code sendAsync} answer as {@code async} says. */
    ScriptedHttpClient async(Async async) {
        this.async = async;
        return this;
    }

    /** The hops {@code sendAsync} holds, in the order they were sent. */
    List<Held> held() {
        return List.copyOf(held);
    }

    List<HttpRequest> requests() {
        return List.copyOf(requests);
    }

    /** How many times a body subscription was cancelled. */
    int cancels() {
        return cancels.get();
    }

    HttpRequest only() {
        if (requests.size() != 1) {
            throw new AssertionError("expected one request, got " + requests);
        }
        return requests.get(0);
    }

    @Override
    public <T> HttpResponse<T> send(HttpRequest request, BodyHandler<T> handler) throws IOException {
        requests.add(request);
        return answer(request, handler);
    }

    private <T> HttpResponse<T> answer(HttpRequest request, BodyHandler<T> handler) throws IOException {
        Reply reply = script.answer(request);
        HttpHeaders headers = HttpHeaders.of(reply.headers(), (name, value) -> true);
        ResponseInfo info = new ResponseInfo() {
            @Override
            public int statusCode() {
                return reply.status();
            }

            @Override
            public HttpHeaders headers() {
                return headers;
            }

            @Override
            public Version version() {
                return Version.HTTP_1_1;
            }
        };
        BodySubscriber<T> subscriber = handler.apply(info);
        subscriber.onSubscribe(new Flow.Subscription() {
            @Override
            public void request(long n) {}

            @Override
            public void cancel() {
                cancels.incrementAndGet();
            }
        });
        subscriber.onNext(List.of(ByteBuffer.wrap(reply.body().getBytes(StandardCharsets.UTF_8))));
        subscriber.onComplete();
        T body = subscriber.getBody().toCompletableFuture().join();
        return new Response<>(reply.status(), request, headers, body);
    }

    @Override
    public <T> CompletableFuture<HttpResponse<T>> sendAsync(HttpRequest request, BodyHandler<T> handler) {
        if (async == Async.HELD || async == Async.HELD_UNCANCELLABLE) {
            requests.add(request);
            CompletableFuture<HttpResponse<T>> future = async == Async.HELD
                    ? new CompletableFuture<>()
                    : new CompletableFuture<>() {
                        @Override
                        public boolean cancel(boolean mayInterruptIfRunning) {
                            return false;
                        }
                    };
            held.add(new Held(future, () -> {
                try {
                    future.complete(answer(request, handler));
                } catch (IOException e) {
                    future.completeExceptionally(e);
                }
            }));
            return future;
        }
        CompletableFuture<HttpResponse<T>> future;
        try {
            future = CompletableFuture.completedFuture(send(request, handler));
        } catch (IOException e) {
            future = CompletableFuture.failedFuture(e);
        } catch (RuntimeException e) {
            if (async == Async.THROWING) {
                throw e;
            }
            future = CompletableFuture.failedFuture(e);
        }
        return async == Async.DEPENDENT ? future.thenApply(response -> response) : future;
    }

    @Override
    public <T> CompletableFuture<HttpResponse<T>> sendAsync(
            HttpRequest request, BodyHandler<T> handler, @Nullable PushPromiseHandler<T> pushPromiseHandler) {
        if (pushPromiseHandler != null) {
            HttpRequest push =
                    HttpRequest.newBuilder(request.uri().resolve("/pushed")).build();
            pushPromiseHandler.applyPushPromise(
                    request, push, pushHandler -> CompletableFuture.failedFuture(new IOException("push refused")));
        }
        return sendAsync(request, handler);
    }

    @Override
    public Optional<CookieHandler> cookieHandler() {
        return Optional.empty();
    }

    @Override
    public Optional<Duration> connectTimeout() {
        return Optional.empty();
    }

    @Override
    public Redirect followRedirects() {
        return redirect;
    }

    @Override
    public Optional<ProxySelector> proxy() {
        return Optional.empty();
    }

    @Override
    public SSLContext sslContext() {
        try {
            return SSLContext.getDefault();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public SSLParameters sslParameters() {
        return new SSLParameters();
    }

    @Override
    public Optional<Authenticator> authenticator() {
        return Optional.empty();
    }

    @Override
    public Version version() {
        return Version.HTTP_1_1;
    }

    @Override
    public Optional<Executor> executor() {
        return Optional.empty();
    }

    private record Response<T>(int statusCode, HttpRequest request, HttpHeaders headers, T body)
            implements HttpResponse<T> {

        @Override
        public Optional<HttpResponse<T>> previousResponse() {
            return Optional.empty();
        }

        @Override
        public Optional<SSLSession> sslSession() {
            return Optional.empty();
        }

        @Override
        public URI uri() {
            return request.uri();
        }

        @Override
        public Version version() {
            return Version.HTTP_1_1;
        }
    }
}
