package ai.keycard.oauth.conformance;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import ai.keycard.oauth.AuthorizationCodeClient;
import ai.keycard.oauth.ClientAuthentication;
import ai.keycard.oauth.ClientCredentialsClient;
import ai.keycard.oauth.ConfigurationException;
import ai.keycard.oauth.DeviceAuthorizationClient;
import ai.keycard.oauth.FileTokenSource;
import ai.keycard.oauth.FlyTokenSource;
import ai.keycard.oauth.GcpMetadataTokenSource;
import ai.keycard.oauth.HttpStatusException;
import ai.keycard.oauth.NetworkException;
import ai.keycard.oauth.TokenExchangeContext;
import ai.keycard.oauth.TokenExchangeRequest;
import ai.keycard.oauth.TokenTypes;
import ai.keycard.oauth.WorkloadIdentity;
import ai.keycard.oauth.WorkloadIdentityConfigurationException;
import ai.keycard.oauth.WorkloadIdentityRuntimeException;
import ai.keycard.oauth.testing.StubZone;
import ai.keycard.oauth.testing.StubZone.StubResponse;
import java.io.IOException;
import java.net.SocketTimeoutException;
import java.net.StandardProtocolFamily;
import java.net.URI;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class WorkloadIdentityConformanceTest {

    private static final URI ISSUER = URI.create("https://acme.keycard.cloud");
    private static final URI TOKEN = URI.create("https://acme.keycard.cloud/oauth/token");

    @TempDir
    Path dir;

    @Test
    @DisplayName("the prepared request carries the source token as a jwt-bearer assertion, no Basic")
    void thePreparedRequestCarriesTheSourceTokenAsAJwtBearerAssertionNoBasic() {
        URI resource = URI.create("https://api.example.com");
        TokenExchangeRequest request = WorkloadIdentity.of(() -> "platform.jwt.token")
                .prepareTokenExchangeRequest(TokenExchangeContext.of("subject", resource, ISSUER));

        assertThat(request.clientAssertion()).isEqualTo("platform.jwt.token");
        assertThat(request.clientAssertionType()).isEqualTo(TokenTypes.JWT_BEARER_ASSERTION);
        assertThat(request.subjectTokenType()).isEqualTo(TokenTypes.ACCESS_TOKEN);
        assertThat(request.subjectToken()).isEqualTo("subject");
        assertThat(request.resource()).isEqualTo(resource);
        assertThat(WorkloadIdentity.of(() -> "t").authenticate(ISSUER, TOKEN).headers())
                .isEmpty();
    }

    @Test
    @DisplayName("a changed source token is used on the next request; nothing is cached")
    void aChangedSourceTokenIsUsedOnTheNextRequestNothingIsCached() throws IOException {
        Path file = write("first-token");
        WorkloadIdentity credential = WorkloadIdentity.of(FileTokenSource.of(file));

        assertThat(prepare(credential).clientAssertion()).isEqualTo("first-token");
        Files.writeString(file, "second-token\n");
        assertThat(prepare(credential).clientAssertion()).isEqualTo("second-token");
        assertThat(credential.authenticate(ISSUER, TOKEN).formFields())
                .containsEntry("client_assertion", "second-token");
    }

    @Test
    @DisplayName("a source failure is a runtime error carrying the source identifier and cause")
    void aSourceFailureIsARuntimeErrorCarryingTheSourceIdentifierAndCause() throws IOException {
        Path file = write("token");
        WorkloadIdentity fromFile = WorkloadIdentity.of(FileTokenSource.of(file));
        Files.delete(file);

        assertThatThrownBy(() -> prepare(fromFile))
                .isInstanceOfSatisfying(WorkloadIdentityRuntimeException.class, e -> {
                    assertThat(e.source()).isEqualTo("file");
                    assertThat(e.getCause()).isInstanceOf(IOException.class);
                    assertThat(e.retryable()).isTrue();
                });

        IllegalStateException boom = new IllegalStateException("vault sealed");
        WorkloadIdentity custom = WorkloadIdentity.of(() -> {
            throw boom;
        });
        assertThatThrownBy(() -> prepare(custom)).isInstanceOfSatisfying(WorkloadIdentityRuntimeException.class, e -> {
            assertThat(e.source()).isEqualTo("custom");
            assertThat(e.getCause()).isSameAs(boom);
        });

        WorkloadIdentityRuntimeException typed = new WorkloadIdentityRuntimeException(
                "spire down", "spiffe", new NetworkException("x", new IOException()), true);
        WorkloadIdentity passthrough = WorkloadIdentity.of(() -> {
            throw typed;
        });
        assertThatThrownBy(() -> prepare(passthrough)).isSameAs(typed);
        assertThat(typed.retryable()).isTrue();

        assertThatThrownBy(() -> prepare(WorkloadIdentity.of(() -> "")))
                .isInstanceOfSatisfying(
                        WorkloadIdentityRuntimeException.class,
                        e -> assertThat(e.source()).isEqualTo("custom"));
    }

    @Test
    @DisplayName("a bare lambda is accepted as a source")
    void aBareLambdaIsAcceptedAsASource() {
        AtomicInteger calls = new AtomicInteger();
        WorkloadIdentity credential = WorkloadIdentity.of(() -> "token-" + calls.incrementAndGet());

        assertThat(prepare(credential).clientAssertion()).isEqualTo("token-1");
        assertThat(prepare(credential).clientAssertion()).isEqualTo("token-2");
    }

    @Test
    @DisplayName("a configured client_id rides on the token request; unconfigured, none is sent")
    void aConfiguredClientIdRidesOnTheTokenRequestUnconfiguredNoneIsSent() {
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            zone.respond("POST", StubZone.TOKEN_PATH, 200, "{\"access_token\":\"at\"}");

            ClientCredentialsClient.builder(zone.issuer())
                    .credential(WorkloadIdentity.builder(() -> "platform-token")
                            .clientId("app-cred-1")
                            .build())
                    .build()
                    .requestToken();
            ClientCredentialsClient.builder(zone.issuer())
                    .credential(WorkloadIdentity.of(() -> "platform-token"))
                    .build()
                    .requestToken();

            List<StubZone.RecordedRequest> requests = zone.requests(StubZone.TOKEN_PATH);
            assertThat(requests.get(0).formParams())
                    .containsEntry("client_id", List.of("app-cred-1"))
                    .containsEntry("client_assertion", List.of("platform-token"))
                    .containsEntry("client_assertion_type", List.of(TokenTypes.JWT_BEARER_ASSERTION));
            assertThat(requests.get(1).formParams()).doesNotContainKey("client_id");
            assertThat(requests.get(0).header("Authorization")).isNull();

            assertThat(prepare(WorkloadIdentity.builder(() -> "t")
                                    .clientId("app-cred-1")
                                    .build())
                            .clientId())
                    .isEqualTo("app-cred-1");
            assertThat(prepare(WorkloadIdentity.of(() -> "t")).clientId()).isNull();
        }
    }

    @Test
    @DisplayName("client authentication is form fields only, client_id only when configured")
    void clientAuthenticationIsFormFieldsOnlyClientIdOnlyWhenConfigured() {
        ClientAuthentication with = WorkloadIdentity.builder(() -> "platform-token")
                .clientId("app-cred-1")
                .build()
                .authenticate(ISSUER, TOKEN);
        ClientAuthentication without =
                WorkloadIdentity.of(() -> "platform-token").authenticate(ISSUER, TOKEN);

        assertThat(with.headers()).isEmpty();
        assertThat(with.formFields())
                .containsExactly(
                        Map.entry("client_assertion", "platform-token"),
                        Map.entry("client_assertion_type", TokenTypes.JWT_BEARER_ASSERTION),
                        Map.entry("client_id", "app-cred-1"));
        assertThat(without.formFields()).containsOnlyKeys("client_assertion", "client_assertion_type");
        assertThat(with.formFields()).doesNotContainKey("subject_token_type");
    }

    @Test
    @DisplayName("the code exchange, refresh and device clients refuse a credential without client_id")
    void theCodeExchangeRefreshAndDeviceClientsRefuseACredentialWithoutClientId() {
        AtomicInteger calls = new AtomicInteger();
        WorkloadIdentity withoutId = WorkloadIdentity.of(() -> {
            calls.incrementAndGet();
            return "platform-token";
        });
        String message = "WorkloadIdentity: clientId is required for interactive grants"
                + " (the public ID of a v2 token credential)";
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            assertThatThrownBy(
                            () -> AuthorizationCodeClient.builder(zone.issuer()).credential(withoutId))
                    .isExactlyInstanceOf(ConfigurationException.class)
                    .hasMessage(message);
            assertThatThrownBy(() ->
                            DeviceAuthorizationClient.builder(zone.issuer()).credential(withoutId))
                    .isExactlyInstanceOf(ConfigurationException.class)
                    .hasMessage(message);
            assertThat(zone.requests()).isEmpty();
            assertThat(calls).hasValue(0);

            WorkloadIdentity withId = WorkloadIdentity.builder(() -> "platform-token")
                    .clientId("app-cred-1")
                    .build();
            AuthorizationCodeClient.builder(zone.issuer()).credential(withId).build();
            DeviceAuthorizationClient.builder(zone.issuer()).credential(withId).build();
        }
    }

    @Test
    @DisplayName("client credentials and token exchange run without client_id and don't send one")
    void clientCredentialsAndTokenExchangeRunWithoutClientIdAndDonTSendOne() {
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            zone.respond("POST", StubZone.TOKEN_PATH, 200, "{\"access_token\":\"at\"}");
            WorkloadIdentity withoutId = WorkloadIdentity.of(() -> "platform-token");

            ClientCredentialsClient.builder(zone.issuer())
                    .credential(withoutId)
                    .build()
                    .requestToken();

            assertThat(zone.requests(StubZone.TOKEN_PATH).get(0).formParams())
                    .containsEntry("client_assertion", List.of("platform-token"))
                    .doesNotContainKey("client_id");
            TokenExchangeRequest exchange = prepare(withoutId);
            assertThat(exchange.clientAssertion()).isEqualTo("platform-token");
            assertThat(exchange.clientId()).isNull();
        }
    }

    @Test
    @DisplayName("a token that is not a JWT is sent unchanged")
    void aTokenThatIsNotAJWTIsSentUnchanged() {
        String opaque = "  not-a-jwt: opaque/value  ";
        WorkloadIdentity credential = WorkloadIdentity.of(() -> opaque);

        assertThat(prepare(credential).clientAssertion()).isEqualTo(opaque);
        assertThat(credential.authenticate(ISSUER, TOKEN).formFields()).containsEntry("client_assertion", opaque);
    }

    @Test
    @DisplayName("an explicit token_file_path to a non-empty file is used and validated at construction")
    void anExplicitTokenFilePathToANonEmptyFileIsUsedAndValidatedAtConstruction() throws IOException {
        Path file = write("  file-token\n");

        FileTokenSource source = FileTokenSource.builder()
                .tokenFilePath(file)
                .environment(Map.of("AWS_WEB_IDENTITY_TOKEN_FILE", "/does/not/exist"))
                .build();

        assertThat(source.path()).isEqualTo(file);
        assertThat(source.identityToken()).isEqualTo("file-token");

        Path empty = write(" \n");
        assertThatThrownBy(() -> FileTokenSource.of(empty))
                .isInstanceOfSatisfying(
                        WorkloadIdentityConfigurationException.class,
                        e -> assertThat(e.source()).isEqualTo("file"));
        assertThatThrownBy(() -> FileTokenSource.of(dir.resolve("missing")))
                .isInstanceOf(WorkloadIdentityConfigurationException.class);
    }

    @Test
    @DisplayName("without a path, the first set discovery variable wins, env_var_name first")
    void withoutAPathTheFirstSetDiscoveryVariableWinsEnvVarNameFirst() throws IOException {
        Path custom = write("custom-token");
        Path eks = write("eks-token");
        Path aws = write("aws-token");
        Path azure = write("azure-token");

        assertThat(discover(
                                null,
                                Map.of(
                                        "AWS_WEB_IDENTITY_TOKEN_FILE",
                                        aws.toString(),
                                        "AZURE_FEDERATED_TOKEN_FILE",
                                        azure.toString()))
                        .identityToken())
                .isEqualTo("aws-token");
        assertThat(discover(null, Map.of("AZURE_FEDERATED_TOKEN_FILE", azure.toString()))
                        .identityToken())
                .isEqualTo("azure-token");
        assertThat(discover(
                                null,
                                Map.of(
                                        "KEYCARD_EKS_WORKLOAD_IDENTITY_TOKEN_FILE",
                                        eks.toString(),
                                        "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
                                        aws.toString()))
                        .identityToken())
                .isEqualTo("eks-token");
        assertThat(discover(
                                "MY_TOKEN_FILE",
                                Map.of(
                                        "MY_TOKEN_FILE",
                                        custom.toString(),
                                        "KEYCARD_EKS_WORKLOAD_IDENTITY_TOKEN_FILE",
                                        eks.toString()))
                        .identityToken())
                .isEqualTo("custom-token");
        assertThat(FileTokenSource.DISCOVERY_VARIABLES)
                .containsExactly(
                        "KEYCARD_EKS_WORKLOAD_IDENTITY_TOKEN_FILE",
                        "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
                        "AWS_WEB_IDENTITY_TOKEN_FILE",
                        "AZURE_FEDERATED_TOKEN_FILE");
    }

    @Test
    @DisplayName("no path and no discovery variable is a configuration error at construction")
    void noPathAndNoDiscoveryVariableIsAConfigurationErrorAtConstruction() {
        assertThatThrownBy(() -> discover("MY_TOKEN_FILE", Map.of("UNRELATED", "x")))
                .isInstanceOfSatisfying(WorkloadIdentityConfigurationException.class, e -> {
                    assertThat(e.source()).isEqualTo("file");
                    assertThat(e.getMessage()).contains("MY_TOKEN_FILE", "AZURE_FEDERATED_TOKEN_FILE");
                    assertThat(e.retryable()).isFalse();
                });
    }

    @Test
    @DisplayName("GCP fetch carries the identity path, audience, format=full and Metadata-Flavor")
    void gcpFetchCarriesTheIdentityPathAudienceFormatFullAndMetadataFlavor() {
        try (StubZone metadata = StubZone.start()) {
            metadata.respond(
                    "GET",
                    "/computeMetadata/v1/instance/service-accounts/default/identity",
                    new StubResponse(200, Map.of(), "gcp.signed.jwt\n"));
            GcpMetadataTokenSource source = GcpMetadataTokenSource.builder("https://acme.keycard.cloud/a b")
                    .metadataUrl(metadata.issuer())
                    .build();

            assertThat(source.identityToken()).isEqualTo("gcp.signed.jwt");

            StubZone.RecordedRequest request = metadata.requests().get(0);
            assertThat(request.header("Metadata-Flavor")).isEqualTo("Google");
            assertThat(request.rawQuery()).isEqualTo("audience=https%3A%2F%2Facme.keycard.cloud%2Fa+b&format=full");
        }
    }

    @Test
    @DisplayName("a non-200 GCP response is a runtime error; a blank audience fails at construction")
    void aNonGCPResponseIsARuntimeErrorABlankAudienceFailsAtConstruction() {
        try (StubZone metadata = StubZone.start()) {
            metadata.respond("GET", "/computeMetadata/v1/instance/service-accounts/default/identity", 403, "{}");
            GcpMetadataTokenSource source = GcpMetadataTokenSource.builder("aud")
                    .metadataUrl(metadata.issuer())
                    .build();

            assertThatThrownBy(source::identityToken)
                    .isInstanceOfSatisfying(WorkloadIdentityRuntimeException.class, e -> {
                        assertThat(e.source()).isEqualTo("gcp-metadata");
                        assertThat(e.getCause()).isInstanceOf(HttpStatusException.class);
                    });
        }
        assertThatThrownBy(() -> GcpMetadataTokenSource.builder(" "))
                .isInstanceOfSatisfying(
                        WorkloadIdentityConfigurationException.class,
                        e -> assertThat(e.source()).isEqualTo("gcp-metadata"));
    }

    @Test
    @DisplayName("an unreachable metadata server is a retryable runtime error")
    void anUnreachableMetadataServerIsARetryableRuntimeError() throws IOException {
        GcpMetadataTokenSource source = GcpMetadataTokenSource.builder("aud")
                .metadataUrl(AuthorizationServerDiscoveryConformanceTest.closedPort())
                .build();

        assertThatThrownBy(source::identityToken).isInstanceOfSatisfying(WorkloadIdentityRuntimeException.class, e -> {
            assertThat(e.source()).isEqualTo("gcp-metadata");
            assertThat(e.getCause()).isInstanceOf(NetworkException.class);
            assertThat(e.retryable()).isTrue();
        });
    }

    @Test
    @DisplayName("the GCP 429 is retryable regardless of the body")
    void theGCPIsRetryableRegardlessOfTheBody() {
        for (String body : List.of("", "{\"error\":\"invalid_client\"}")) {
            try (StubZone metadata = StubZone.start()) {
                metadata.respond("GET", "/computeMetadata/v1/instance/service-accounts/default/identity", 429, body);
                GcpMetadataTokenSource source = GcpMetadataTokenSource.builder("aud")
                        .metadataUrl(metadata.issuer())
                        .build();
                assertThatThrownBy(source::identityToken)
                        .isInstanceOfSatisfying(WorkloadIdentityRuntimeException.class, e -> {
                            assertThat(e.source()).isEqualTo("gcp-metadata");
                            assertThat(e.retryable()).isTrue();
                        });
            }
        }
    }

    @Test
    @DisplayName("Fly POSTs {\"aud\": audience} to /v1/tokens/oidc on the overridden socket")
    void flyPOSTsAudAudienceToV1TokensOidcOnTheOverriddenSocket() {
        try (FlyApiStub fly = FlyApiStub.start(dir.resolve("api.sock"), FlyApiStub.http(200, "fly.signed.jwt\n"))) {
            FlyTokenSource source = FlyTokenSource.builder()
                    .audience("https://acme.keycard.cloud")
                    .socketPath(fly.socket())
                    .build();

            assertThat(source.identityToken()).isEqualTo("fly.signed.jwt");

            FlyApiStub.Request request = fly.requests().get(0);
            assertThat(request.requestLine()).isEqualTo("POST /v1/tokens/oidc HTTP/1.1");
            assertThat(request.header("Content-Type")).isEqualTo("application/json");
            assertThat(request.body()).isEqualTo("{\"aud\":\"https://acme.keycard.cloud\"}");
        }
    }

    @Test
    @DisplayName("without an audience the body is {}; the default socket is /.fly/api")
    void flyUsesAnEmptyBodyWithoutAnAudienceAndDefaultsToFlyApiSocket() {
        assertThat(FlyTokenSource.DEFAULT_SOCKET_PATH).isEqualTo(Path.of("/.fly/api"));
        assertThat(FlyTokenSource.builder().build()).hasToString("FlyTokenSource[/.fly/api]");
        try (FlyApiStub fly = FlyApiStub.start(dir.resolve("api.sock"), FlyApiStub.http(200, "fly.jwt"))) {
            FlyTokenSource source =
                    FlyTokenSource.builder().socketPath(fly.socket()).build();

            assertThat(source.identityToken()).isEqualTo("fly.jwt");
            assertThat(fly.requests().get(0).body()).isEqualTo("{}");
        }
    }

    @Test
    @DisplayName("the Fly 429 is retryable regardless of the body")
    void flyRateLimitIsRetryableRegardlessOfTheBody() {
        for (String body : List.of("", "{\"error\":\"invalid_client\"}")) {
            try (FlyApiStub fly = FlyApiStub.start(dir.resolve("api.sock"), FlyApiStub.http(429, body))) {
                FlyTokenSource source =
                        FlyTokenSource.builder().socketPath(fly.socket()).build();
                assertThatThrownBy(source::identityToken)
                        .isInstanceOfSatisfying(WorkloadIdentityRuntimeException.class, e -> {
                            assertThat(e.source()).isEqualTo("fly");
                            assertThat(e.retryable()).isTrue();
                            assertThat(e.getCause())
                                    .isInstanceOfSatisfying(
                                            HttpStatusException.class,
                                            s -> assertThat(s.status()).isEqualTo(429));
                        });
            }
        }
    }

    @Test
    @DisplayName("Fly 5xx is retryable; another 4xx is not")
    void flyStatusClassification() {
        for (int status : List.of(500, 503, 403, 404)) {
            try (FlyApiStub fly = FlyApiStub.start(dir.resolve("api.sock"), FlyApiStub.http(status, "nope"))) {
                FlyTokenSource source =
                        FlyTokenSource.builder().socketPath(fly.socket()).build();
                assertThatThrownBy(source::identityToken)
                        .isInstanceOfSatisfying(WorkloadIdentityRuntimeException.class, e -> {
                            assertThat(e.source()).isEqualTo("fly");
                            assertThat(e.retryable()).isEqualTo(status >= 500);
                        });
            }
        }
    }

    @Test
    @DisplayName("Fly: a missing socket and a silent API are retryable network failures")
    void flyUnreachable() {
        FlyTokenSource missing =
                FlyTokenSource.builder().socketPath(dir.resolve("absent.sock")).build();
        assertThatThrownBy(missing::identityToken).isInstanceOfSatisfying(WorkloadIdentityRuntimeException.class, e -> {
            assertThat(e.source()).isEqualTo("fly");
            assertThat(e.getCause()).isInstanceOf(NetworkException.class);
            assertThat(e.retryable()).isTrue();
        });

        try (FlyApiStub fly = FlyApiStub.start(dir.resolve("api.sock"), null)) {
            FlyTokenSource silent = FlyTokenSource.builder()
                    .socketPath(fly.socket())
                    .timeout(Duration.ofMillis(200))
                    .build();
            assertThatThrownBy(silent::identityToken)
                    .isInstanceOfSatisfying(WorkloadIdentityRuntimeException.class, e -> {
                        assertThat(e.getCause()).isInstanceOf(NetworkException.class);
                        assertThat(e.getCause().getCause()).isInstanceOf(SocketTimeoutException.class);
                        assertThat(e.retryable()).isTrue();
                    });
        }
    }

    @Test
    @DisplayName("Fly: a write the API never reads times out within the deadline")
    void flyWriteTimeout() {
        String audience = "a".repeat(4 * 1024 * 1024);
        try (FlyApiStub fly = FlyApiStub.deaf(dir.resolve("api.sock"))) {
            FlyTokenSource source = FlyTokenSource.builder()
                    .audience(audience)
                    .socketPath(fly.socket())
                    .timeout(Duration.ofMillis(300))
                    .build();
            assertTimeoutPreemptively(
                    Duration.ofSeconds(5),
                    () -> assertThatThrownBy(source::identityToken)
                            .isInstanceOfSatisfying(WorkloadIdentityRuntimeException.class, e -> {
                                assertThat(e.source()).isEqualTo("fly");
                                assertThat(e.retryable()).isTrue();
                                assertThat(e.getCause()).isInstanceOf(NetworkException.class);
                                assertThat(e.getCause().getCause()).isInstanceOf(SocketTimeoutException.class);
                            }));
        }
    }

    @Test
    @DisplayName("Fly: a connect to a socket whose backlog is full fails within the deadline")
    void flyConnectBacklogFull() throws IOException {
        Path socket = dir.resolve("full.sock");
        List<SocketChannel> fillers = new ArrayList<>();
        try (ServerSocketChannel server = ServerSocketChannel.open(StandardProtocolFamily.UNIX)) {
            server.bind(UnixDomainSocketAddress.of(socket), 1);
            try {
                for (int i = 0; i < 16; i++) {
                    SocketChannel filler = SocketChannel.open(StandardProtocolFamily.UNIX);
                    fillers.add(filler);
                    filler.configureBlocking(false);
                    filler.connect(UnixDomainSocketAddress.of(socket));
                }
            } catch (IOException backlogFull) {
                // The backlog is full once a non-blocking connect is refused.
            }
            FlyTokenSource source = FlyTokenSource.builder()
                    .socketPath(socket)
                    .timeout(Duration.ofMillis(300))
                    .build();
            assertTimeoutPreemptively(
                    Duration.ofSeconds(5),
                    () -> assertThatThrownBy(source::identityToken)
                            .isInstanceOfSatisfying(WorkloadIdentityRuntimeException.class, e -> {
                                assertThat(e.source()).isEqualTo("fly");
                                assertThat(e.retryable()).isTrue();
                                assertThat(e.getCause()).isInstanceOf(NetworkException.class);
                            }));
        } finally {
            for (SocketChannel filler : fillers) {
                filler.close();
            }
        }
    }

    @Test
    @DisplayName("Fly: an interrupt ends the wait at once, is retryable, and leaves the flag set")
    void flyInterrupted() throws InterruptedException {
        try (FlyApiStub fly = FlyApiStub.start(dir.resolve("api.sock"), null)) {
            FlyTokenSource source = FlyTokenSource.builder()
                    .socketPath(fly.socket())
                    .timeout(Duration.ofSeconds(30))
                    .build();
            AtomicReference<Throwable> failure = new AtomicReference<>();
            AtomicReference<Boolean> flagSet = new AtomicReference<>();
            Thread caller = new Thread(() -> {
                try {
                    source.identityToken();
                } catch (RuntimeException e) {
                    failure.set(e);
                }
                flagSet.set(Thread.currentThread().isInterrupted());
            });
            caller.start();
            while (fly.requests().isEmpty()) {
                Thread.sleep(10);
            }
            long start = System.nanoTime();
            caller.interrupt();
            caller.join(5_000);

            assertThat(caller.isAlive()).isFalse();
            assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(2));
            assertThat(flagSet.get()).isTrue();
            assertThat(failure.get()).isInstanceOfSatisfying(WorkloadIdentityRuntimeException.class, e -> {
                assertThat(e.source()).isEqualTo("fly");
                assertThat(e.retryable()).isTrue();
                assertThat(e.getCause()).isInstanceOf(NetworkException.class);
                assertThat(e.getCause().getCause()).isInstanceOf(InterruptedException.class);
            });
        }
    }

    @Test
    @DisplayName("Fly: an already interrupted caller sends nothing and gets a retryable error")
    void flyInterruptedBeforeSend() {
        try (FlyApiStub fly = FlyApiStub.start(dir.resolve("api.sock"), FlyApiStub.http(200, "fly.jwt"))) {
            FlyTokenSource source =
                    FlyTokenSource.builder().socketPath(fly.socket()).build();
            Thread.currentThread().interrupt();
            try {
                assertThatThrownBy(source::identityToken)
                        .isInstanceOfSatisfying(WorkloadIdentityRuntimeException.class, e -> {
                            assertThat(e.retryable()).isTrue();
                            assertThat(e.getCause().getCause()).isInstanceOf(InterruptedException.class);
                        });
                assertThat(Thread.currentThread().isInterrupted()).isTrue();
            } finally {
                Thread.interrupted();
            }
            assertThat(fly.requests()).isEmpty();
        }
    }

    @Test
    @DisplayName("Fly: a chunk size past the body cap is a non-retryable malformed response")
    void flyOversizedChunk() {
        for (String size : List.of("7fffffff", "7ffffffe", "100001")) {
            String chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n" + size
                    + "\r\nfly.jwt\r\n0\r\n\r\n";
            try (FlyApiStub fly = FlyApiStub.start(dir.resolve("chunk.sock"), chunked)) {
                FlyTokenSource source =
                        FlyTokenSource.builder().socketPath(fly.socket()).build();
                assertThatThrownBy(source::identityToken)
                        .isInstanceOfSatisfying(WorkloadIdentityRuntimeException.class, e -> {
                            assertThat(e.source()).isEqualTo("fly");
                            assertThat(e.retryable()).isFalse();
                            assertThat(e).hasMessageContaining("malformed");
                            assertThat(e.getCause())
                                    .isInstanceOf(IOException.class)
                                    .hasMessage("bad chunk size");
                        });
            }
        }
    }

    @Test
    @DisplayName("Fly: a chunked response is decoded; an empty token is a non-retryable runtime error")
    void flyResponseBodies() {
        String chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                + "4\r\nfly.\r\n6;ext=1\r\nsigned\r\n0\r\n\r\n";
        try (FlyApiStub fly = FlyApiStub.start(dir.resolve("chunked.sock"), chunked)) {
            assertThat(FlyTokenSource.builder().socketPath(fly.socket()).build().identityToken())
                    .isEqualTo("fly.signed");
        }
        try (FlyApiStub fly = FlyApiStub.start(dir.resolve("empty.sock"), FlyApiStub.http(200, " \n"))) {
            FlyTokenSource source =
                    FlyTokenSource.builder().socketPath(fly.socket()).build();
            assertThatThrownBy(source::identityToken)
                    .isInstanceOfSatisfying(WorkloadIdentityRuntimeException.class, e -> {
                        assertThat(e.source()).isEqualTo("fly");
                        assertThat(e.retryable()).isFalse();
                    });
        }
    }

    @Test
    @DisplayName("Fly: a blank audience or a null or non-positive timeout fails at construction")
    void flyConfiguration() {
        assertThatThrownBy(() -> FlyTokenSource.builder().audience(" "))
                .isInstanceOfSatisfying(WorkloadIdentityConfigurationException.class, e -> {
                    assertThat(e.source()).isEqualTo("fly");
                    assertThat(e.retryable()).isFalse();
                });
        assertThatThrownBy(() -> FlyTokenSource.builder().timeout(Duration.ZERO))
                .isInstanceOf(WorkloadIdentityConfigurationException.class);
        assertThatThrownBy(() -> FlyTokenSource.builder().timeout(null))
                .isInstanceOfSatisfying(
                        WorkloadIdentityConfigurationException.class,
                        e -> assertThat(e.source()).isEqualTo("fly"));
    }

    @Test
    @DisplayName("Fly: a WorkloadIdentity over the source sends its token as the client assertion")
    void flyCredential() {
        try (FlyApiStub fly = FlyApiStub.start(dir.resolve("api.sock"), FlyApiStub.http(200, "fly.jwt"))) {
            WorkloadIdentity credential = WorkloadIdentity.of(
                    FlyTokenSource.builder().socketPath(fly.socket()).build());
            assertThat(prepare(credential).clientAssertion()).isEqualTo("fly.jwt");
        }
    }

    @Test
    @DisplayName("an empty or missing file is retryable only after construction")
    void anEmptyOrMissingFileIsRetryableOnlyAfterConstruction() throws IOException {
        for (boolean remove : List.of(false, true)) {
            Path path = write("token");
            FileTokenSource source = FileTokenSource.of(path);
            if (remove) {
                Files.delete(path);
            } else {
                Files.writeString(path, "");
            }
            assertThatThrownBy(source::identityToken)
                    .isInstanceOfSatisfying(WorkloadIdentityRuntimeException.class, e -> {
                        assertThat(e.source()).isEqualTo("file");
                        assertThat(e.retryable()).isTrue();
                    });
            assertThatThrownBy(() -> FileTokenSource.of(path))
                    .isInstanceOfSatisfying(
                            WorkloadIdentityConfigurationException.class,
                            e -> assertThat(e.retryable()).isFalse());
        }
    }

    @Test
    @DisplayName("a custom failure is non-retryable even with a 429 cause")
    void aCustomFailureIsNonRetryableEvenWithACause() {
        for (RuntimeException cause :
                List.of(new IllegalStateException("source failed"), new HttpStatusException("rate limited", 429, ""))) {
            WorkloadIdentity custom = WorkloadIdentity.of(() -> {
                throw cause;
            });
            assertThatThrownBy(() -> prepare(custom))
                    .isInstanceOfSatisfying(WorkloadIdentityRuntimeException.class, e -> {
                        assertThat(e.source()).isEqualTo("custom");
                        assertThat(e.getCause()).isSameAs(cause);
                        assertThat(e.retryable()).isFalse();
                    });
        }
    }

    @Test
    @DisplayName("an explicitly marked custom error passes through unchanged")
    void anExplicitlyMarkedCustomErrorPassesThroughUnchanged() {
        IOException cause = new IOException("source unavailable");
        WorkloadIdentityRuntimeException marked =
                new WorkloadIdentityRuntimeException("transient", "test-source", cause, true);
        WorkloadIdentity credential = WorkloadIdentity.of(() -> {
            throw marked;
        });
        assertThatThrownBy(() -> prepare(credential)).isSameAs(marked);
        assertThat(marked.source()).isEqualTo("test-source");
        assertThat(marked.getCause()).isSameAs(cause);
        assertThat(marked.retryable()).isTrue();
    }

    private static TokenExchangeRequest prepare(WorkloadIdentity credential) {
        return credential.prepareTokenExchangeRequest(TokenExchangeContext.of("subject", null, ISSUER));
    }

    private FileTokenSource discover(String envVarName, Map<String, String> environment) {
        FileTokenSource.Builder builder = FileTokenSource.builder().environment(environment);
        if (envVarName != null) {
            builder.envVarName(envVarName);
        }
        return builder.build();
    }

    private Path write(String contents) throws IOException {
        return Files.writeString(Files.createTempFile(dir, "token", ".jwt"), contents);
    }
}
