package ai.keycard.oauth.conformance;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import ai.keycard.oauth.AuthorizationCodeClient;
import ai.keycard.oauth.ClientSecret;
import ai.keycard.oauth.ConfigurationException;
import ai.keycard.oauth.Credential;
import ai.keycard.oauth.InteractionTimeoutException;
import ai.keycard.oauth.OAuthErrorException;
import ai.keycard.oauth.OAuthProtocolException;
import ai.keycard.oauth.Pkce;
import ai.keycard.oauth.TokenExchangeRequest;
import ai.keycard.oauth.TokenResponse;
import ai.keycard.oauth.TokenTypes;
import ai.keycard.oauth.WebAppFlow;
import ai.keycard.oauth.WebIdentity;
import ai.keycard.oauth.WorkloadIdentity;
import ai.keycard.oauth.WorkloadIdentityRuntimeException;
import ai.keycard.oauth.testing.StubZone;
import com.nimbusds.jose.JWSObject;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class AuthorizationCodePkceConformanceTest {

    private static final URI REDIRECT = URI.create("http://127.0.0.1:8765/callback");
    private static final String TOKENS = "{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"expires_in\":3600,"
            + "\"refresh_token\":\"rt-2\",\"id_token\":\"idt\",\"scope\":\"openid\"}";

    @Test
    @DisplayName("a generated verifier is 43 to 128 unreserved characters")
    void aGeneratedVerifierIsToUnreservedCharacters() {
        for (int i = 0; i < 20; i++) {
            String verifier = Pkce.generate().codeVerifier();
            assertThat(verifier).hasSizeBetween(43, 128).matches("[A-Za-z0-9._~-]+");
        }
        assertThat(Pkce.generate().codeVerifier()).isNotEqualTo(Pkce.generate().codeVerifier());
        assertThatThrownBy(() -> Pkce.s256("too-short")).isInstanceOf(ConfigurationException.class);
    }

    @Test
    @DisplayName("the S256 challenge is BASE64URL(SHA-256(verifier))")
    void s256ChallengeIsTheBase64UrlEncodedSha256DigestOfTheVerifier() throws Exception {
        String verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        Pkce pkce = Pkce.s256(verifier);

        assertThat(pkce.codeChallenge()).isEqualTo("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        assertThat(pkce.codeChallenge())
                .isEqualTo(Base64.getUrlEncoder()
                        .withoutPadding()
                        .encodeToString(MessageDigest.getInstance("SHA-256")
                                .digest(verifier.getBytes(StandardCharsets.US_ASCII))));
        assertThat(pkce.codeChallengeMethod()).isEqualTo("S256");
        assertThat(pkce.toString()).doesNotContain(verifier);
    }

    @Test
    @DisplayName("the authorize URL carries response_type, client_id, redirect_uri, the challenge and scope")
    void theAuthorizeURLCarriesResponseTypeClientIdRedirectUriTheChallengeAndScope() {
        Pkce pkce = Pkce.generate();
        URI url = AuthorizationCodeClient.buildAuthorizeUrl(
                URI.create("https://acme.keycard.cloud/oauth/authorize"),
                "my-cli",
                REDIRECT,
                pkce,
                "st",
                List.of("openid", "email"),
                List.of());

        Map<String, List<String>> query = query(url);
        assertThat(url.getPath()).isEqualTo("/oauth/authorize");
        assertThat(query)
                .containsEntry("response_type", List.of("code"))
                .containsEntry("client_id", List.of("my-cli"))
                .containsEntry("redirect_uri", List.of(REDIRECT.toString()))
                .containsEntry("code_challenge", List.of(pkce.codeChallenge()))
                .containsEntry("code_challenge_method", List.of("S256"))
                .containsEntry("scope", List.of("openid email"))
                .containsEntry("state", List.of("st"))
                .doesNotContainKey("resource");
    }

    @Test
    @DisplayName("preserve unrelated endpoint query parameters and replace SDK parameters")
    void preserveUnrelatedEndpointQueryParametersAndReplaceSDKParameters() {
        URI url = AuthorizationCodeClient.buildAuthorizeUrl(
                URI.create("https://as.example/authorize?tenant=acme&client_id=x&client%5Fid=y#step"),
                "sdk-client",
                REDIRECT,
                Pkce.generate(),
                null,
                List.of(),
                List.of());

        assertThat(query(url))
                .containsEntry("tenant", List.of("acme"))
                .containsEntry("client_id", List.of("sdk-client"));
        assertThat(query(url).values()).allSatisfy(values -> assertThat(values).hasSize(1));
        assertThat(url.getRawFragment()).isEqualTo("step");
    }

    @Test
    @DisplayName("replace inherited resources with distinct SDK resources in order")
    void replaceInheritedResourcesWithDistinctSDKResourcesInOrder() {
        URI endpoint = URI.create("https://as.example/authorize?resource=https://old");
        URI a = URI.create("a");
        URI b = URI.create("b");
        Pkce pkce = Pkce.generate();
        for (List<URI> resources : List.of(List.of(a, b), List.of(a, b, a))) {
            URI url = AuthorizationCodeClient.buildAuthorizeUrl(
                    endpoint, "sdk-client", REDIRECT, pkce, null, List.of(), resources);
            assertThat(query(url).get("resource")).containsExactly("a", "b");
        }
        URI url = AuthorizationCodeClient.buildAuthorizeUrl(
                endpoint, "sdk-client", REDIRECT, pkce, null, List.of(), List.of());
        assertThat(query(url).get("resource")).containsExactly("https://old");
    }

    @Test
    @DisplayName("web-app begin sends one resource parameter per distinct value")
    void webAppBeginSendsOneResourceParameterPerDistinctValue() {
        try (StubZone zone = zone()) {
            URI ledger = URI.create("https://ledger.example");
            URI crm = URI.create("https://crm.example");
            WebAppFlow flow = client(zone).begin(REDIRECT, List.of(), List.of(ledger, crm, ledger));
            assertThat(query(flow.url()).get("resource")).containsExactly(ledger.toString(), crm.toString());
        }
    }

    @Test
    @DisplayName("a public client exchanges the code with client_id in the body and no Basic")
    void aPublicClientExchangesTheCodeWithClientIdInTheBodyAndNoBasic() {
        try (StubZone zone = zone()) {
            TokenResponse token = AuthorizationCodeClient.builder(zone.issuer())
                    .clientId("my-cli")
                    .build()
                    .exchangeCode("the-code", "the-verifier-the-verifier-the-verifier-1234", REDIRECT);

            StubZone.RecordedRequest request =
                    zone.requests(StubZone.TOKEN_PATH).get(0);
            assertThat(request.formParams())
                    .containsEntry("grant_type", List.of("authorization_code"))
                    .containsEntry("code", List.of("the-code"))
                    .containsEntry("code_verifier", List.of("the-verifier-the-verifier-the-verifier-1234"))
                    .containsEntry("redirect_uri", List.of(REDIRECT.toString()))
                    .containsEntry("client_id", List.of("my-cli"));
            assertThat(request.header("Authorization")).isNull();
            assertThat(token.refreshToken()).isEqualTo("rt-2");
            assertThat(token.idToken()).isEqualTo("idt");
        }
    }

    @Test
    @DisplayName("a confidential client sends Basic and doesn't repeat client_id in the body")
    void aConfidentialClientSendsBasicAndDoesnTRepeatClientIdInTheBody() {
        try (StubZone zone = zone()) {
            AuthorizationCodeClient.builder(zone.issuer())
                    .clientId("web-app")
                    .clientSecret("s3cret")
                    .build()
                    .exchangeCode("c", "v".repeat(43), REDIRECT);

            StubZone.RecordedRequest request =
                    zone.requests(StubZone.TOKEN_PATH).get(0);
            assertThat(request.header("Authorization"))
                    .isEqualTo("Basic " + ClientSecretConformanceTest.basic("web-app", "s3cret"));
            assertThat(request.formParams()).doesNotContainKey("client_id");
        }
    }

    @Test
    @DisplayName("an OAuth error response is a typed error carrying error and error_description")
    void anOAuthErrorResponseIsATypedErrorCarryingErrorAndErrorDescription() {
        try (StubZone zone = StubZone.start().serveDiscovery()) {
            zone.respond(
                    "POST",
                    StubZone.TOKEN_PATH,
                    400,
                    "{\"error\":\"invalid_grant\",\"error_description\":\"code used\"}");

            assertThatThrownBy(() -> AuthorizationCodeClient.builder(zone.issuer())
                            .clientId("my-cli")
                            .build()
                            .exchangeCode("c", "v".repeat(43), REDIRECT))
                    .isInstanceOfSatisfying(OAuthErrorException.class, e -> {
                        assertThat(e.error()).isEqualTo("invalid_grant");
                        assertThat(e.errorDescription()).isEqualTo("code used");
                    });
        }
    }

    @Test
    @DisplayName("begin returns url, state, verifier and resources; one resource parameter each")
    void beginReturnsUrlStateVerifierAndResourcesOneResourceParameterEach() {
        try (StubZone zone = zone()) {
            URI ledger = URI.create("https://ledger.example");
            URI crm = URI.create("https://crm.example");
            WebAppFlow flow = client(zone).begin(REDIRECT, List.of("openid"), List.of(ledger, crm));

            Map<String, List<String>> query = query(flow.url());
            assertThat(flow.url().toString())
                    .startsWith(zone.url(StubZone.AUTHORIZE_PATH).toString());
            assertThat(query).containsEntry("state", List.of(flow.state()));
            assertThat(query)
                    .containsEntry(
                            "code_challenge",
                            List.of(Pkce.s256(flow.codeVerifier()).codeChallenge()));
            assertThat(query.get("resource")).containsExactly(ledger.toString(), crm.toString());
            assertThat(flow.resources()).containsExactly(ledger, crm);
            assertThat(flow.state()).hasSizeGreaterThanOrEqualTo(22);
            assertThat(flow.toString()).doesNotContain(flow.codeVerifier());
        }
    }

    @Test
    @DisplayName("complete with a matching state exchanges the code and never sends resource")
    void completeWithAMatchingStateExchangesTheCodeAndNeverSendsResource() {
        try (StubZone zone = zone()) {
            AuthorizationCodeClient client = client(zone);
            WebAppFlow flow = client.begin(REDIRECT, List.of(), List.of(URI.create("https://ledger.example")));

            TokenResponse token = client.complete(
                    Map.of("code", "the-code", "state", flow.state()), flow.state(), flow.codeVerifier(), REDIRECT);

            assertThat(token.accessToken()).isEqualTo("at");
            assertThat(zone.requests(StubZone.TOKEN_PATH).get(0).formParams())
                    .containsEntry("code", List.of("the-code"))
                    .containsEntry("code_verifier", List.of(flow.codeVerifier()))
                    .containsEntry("redirect_uri", List.of(REDIRECT.toString()))
                    .doesNotContainKey("resource");
        }
    }

    @Test
    @DisplayName("a wrong or missing state is rejected before any token request")
    void aWrongOrMissingStateIsRejectedBeforeAnyTokenRequest() {
        try (StubZone zone = zone()) {
            AuthorizationCodeClient client = client(zone);
            WebAppFlow flow = client.begin(REDIRECT, List.of(), List.of());

            assertThatThrownBy(() -> client.complete(
                            Map.of("code", "c", "state", "forged"), flow.state(), flow.codeVerifier(), REDIRECT))
                    .isInstanceOfSatisfying(
                            OAuthProtocolException.class,
                            e -> assertThat(e.code()).isEqualTo("state_mismatch"));
            assertThatThrownBy(() -> client.complete(Map.of("code", "c"), flow.state(), flow.codeVerifier(), REDIRECT))
                    .isInstanceOf(OAuthProtocolException.class);
            assertThatThrownBy(() ->
                            client.complete(Map.of("state", flow.state()), flow.state(), flow.codeVerifier(), REDIRECT))
                    .isInstanceOfSatisfying(
                            OAuthProtocolException.class,
                            e -> assertThat(e.code()).isEqualTo("invalid_callback"));
            assertThat(zone.requests(StubZone.TOKEN_PATH)).isEmpty();
        }
    }

    @Test
    @DisplayName("error=access_denied in the callback is a typed error with no token request")
    void errorAccessDeniedInTheCallbackIsATypedErrorWithNoTokenRequest() {
        try (StubZone zone = zone()) {
            AuthorizationCodeClient client = client(zone);

            assertThatThrownBy(() -> client.complete(
                            Map.of("error", "access_denied", "error_description", "user said no", "state", "s"),
                            "s",
                            "v".repeat(43),
                            REDIRECT))
                    .isInstanceOfSatisfying(OAuthErrorException.class, e -> {
                        assertThat(e.error()).isEqualTo("access_denied");
                        assertThat(e.errorDescription()).isEqualTo("user said no");
                        assertThat(e.retryable()).isFalse();
                    });
            assertThat(zone.requests(StubZone.TOKEN_PATH)).isEmpty();
        }
    }

    @Test
    @DisplayName(
            "a public refresh sends grant_type, refresh_token, client_id and each resource; invalid_grant is permanent, 5xx retryable")
    void aPublicRefreshSendsGrantTypeRefreshTokenClientIdAndEachResourceInvalidGrantIsPermanent5xxRetryable() {
        try (StubZone zone = zone()) {
            AuthorizationCodeClient client = client(zone);
            URI ledger = URI.create("https://ledger.example");

            TokenResponse renewed = client.refresh("rt-1", List.of(ledger), List.of());

            StubZone.RecordedRequest request =
                    zone.requests(StubZone.TOKEN_PATH).get(0);
            assertThat(request.formParams())
                    .containsEntry("grant_type", List.of("refresh_token"))
                    .containsEntry("refresh_token", List.of("rt-1"))
                    .containsEntry("client_id", List.of("my-cli"))
                    .containsEntry("resource", List.of(ledger.toString()))
                    .doesNotContainKeys("subject_token_type", "scope");
            assertThat(request.header("Authorization")).isNull();
            assertThat(renewed.refreshToken()).isEqualTo("rt-2");

            zone.respond("POST", StubZone.TOKEN_PATH, 400, "{\"error\":\"invalid_grant\"}");
            assertThatThrownBy(() -> client.refresh("rt-1", List.of(), List.of()))
                    .isInstanceOfSatisfying(OAuthErrorException.class, e -> {
                        assertThat(e.error()).isEqualTo("invalid_grant");
                        assertThat(e.retryable()).isFalse();
                    });

            zone.respond("POST", StubZone.TOKEN_PATH, 503, "{}");
            assertThatThrownBy(() -> client.refresh("rt-1", List.of(), List.of()))
                    .isInstanceOfSatisfying(
                            ai.keycard.oauth.HttpStatusException.class,
                            e -> assertThat(e.retryable()).isTrue());
        }
    }

    @Test
    @DisplayName("a credential refresh sends its form fields and headers, never subject_token_type")
    void aCredentialRefreshSendsItsFormFieldsAndHeadersNeverSubjectTokenType() {
        try (StubZone zone = zone()) {
            AuthorizationCodeClient.builder(zone.issuer())
                    .credential(WorkloadIdentity.builder(() -> "svid")
                            .clientId("engine")
                            .build())
                    .build()
                    .refresh("rt-1", List.of(URI.create("https://ledger.example")), List.of());

            StubZone.RecordedRequest request =
                    zone.requests(StubZone.TOKEN_PATH).get(0);
            assertThat(request.formParams())
                    .containsEntry("client_assertion", List.of("svid"))
                    .containsEntry("client_assertion_type", List.of(TokenTypes.JWT_BEARER_ASSERTION))
                    .containsEntry("client_id", List.of("engine"))
                    .containsEntry("resource", List.of("https://ledger.example"))
                    .doesNotContainKey("subject_token_type");

            AuthorizationCodeClient.builder(zone.issuer())
                    .credential(ClientSecret.of("web-app", "s3cret"))
                    .build()
                    .refresh("rt-1", List.of(), List.of());
            assertThat(zone.requests(StubZone.TOKEN_PATH).get(1).header("Authorization"))
                    .isEqualTo("Basic " + ClientSecretConformanceTest.basic("web-app", "s3cret"));

            assertThatThrownBy(() -> AuthorizationCodeClient.builder(zone.issuer())
                            .credential(ClientSecret.of("a", "b"))
                            .clientId("a")
                            .build())
                    .isInstanceOf(ConfigurationException.class);
            assertThat(zone.requests(StubZone.TOKEN_PATH)).hasSize(2);
        }
    }

    @Test
    @DisplayName("a credential code exchange sends its form fields and headers, never subject_token_type")
    void aCredentialCodeExchangeSendsItsFormFieldsAndHeadersNeverSubjectTokenType() {
        try (StubZone zone = zone()) {
            AuthorizationCodeClient.builder(zone.issuer())
                    .credential(workload())
                    .build()
                    .exchangeCode("the-code", "v".repeat(43), REDIRECT);

            StubZone.RecordedRequest request =
                    zone.requests(StubZone.TOKEN_PATH).get(0);
            assertThat(request.formParams())
                    .containsEntry("grant_type", List.of("authorization_code"))
                    .containsEntry("code", List.of("the-code"))
                    .containsEntry("code_verifier", List.of("v".repeat(43)))
                    .containsEntry("redirect_uri", List.of(REDIRECT.toString()))
                    .containsEntry("client_assertion", List.of("platform-token"))
                    .containsEntry("client_assertion_type", List.of(TokenTypes.JWT_BEARER_ASSERTION))
                    .containsEntry("client_id", List.of("app-cred-1"))
                    .doesNotContainKey("subject_token_type");
            assertThat(request.header("Authorization")).isNull();

            AuthorizationCodeClient.builder(zone.issuer())
                    .credential(ClientSecret.of("web-app", "s3cret"))
                    .build()
                    .exchangeCode("c", "v".repeat(43), REDIRECT);
            assertThat(zone.requests(StubZone.TOKEN_PATH).get(1).header("Authorization"))
                    .isEqualTo("Basic " + ClientSecretConformanceTest.basic("web-app", "s3cret"));
        }
    }

    @Test
    @DisplayName("credential with client_id or client_secret, or without client authentication, fails first")
    void credentialWithClientIdOrClientSecretOrWithoutClientAuthenticationFailsFirst() {
        try (StubZone zone = zone()) {
            assertThatThrownBy(() -> AuthorizationCodeClient.builder(zone.issuer())
                            .credential(workload())
                            .clientId("app-cred-1")
                            .build())
                    .isInstanceOf(ConfigurationException.class);
            assertThatThrownBy(() -> AuthorizationCodeClient.builder(zone.issuer())
                            .credential(workload())
                            .clientSecret("s3cret")
                            .build())
                    .isInstanceOf(ConfigurationException.class);
            Credential exchangeOnly = context ->
                    TokenExchangeRequest.builder(context.subjectToken()).build();
            assertThatThrownBy(
                            () -> AuthorizationCodeClient.builder(zone.issuer()).credential(exchangeOnly))
                    .isInstanceOf(ConfigurationException.class);
            assertThat(zone.requests()).isEmpty();
        }
    }

    @Test
    @DisplayName("begin sends the credential's client_id alone; complete adds the assertion")
    void beginSendsTheCredentialSClientIdAloneCompleteAddsTheAssertion() {
        try (StubZone zone = zone()) {
            AuthorizationCodeClient client = AuthorizationCodeClient.builder(zone.issuer())
                    .credential(workload())
                    .build();
            WebAppFlow flow = client.begin(REDIRECT, List.of("openid"), List.of());

            assertThat(query(flow.url()))
                    .containsEntry("client_id", List.of("app-cred-1"))
                    .doesNotContainKeys("client_assertion", "client_assertion_type");

            client.complete(
                    Map.of("code", "the-code", "state", flow.state()), flow.state(), flow.codeVerifier(), REDIRECT);

            StubZone.RecordedRequest request =
                    zone.requests(StubZone.TOKEN_PATH).get(0);
            assertThat(request.formParams())
                    .containsEntry("client_assertion", List.of("platform-token"))
                    .containsEntry("client_assertion_type", List.of(TokenTypes.JWT_BEARER_ASSERTION))
                    .containsEntry("client_id", List.of("app-cred-1"));
            assertThat(request.header("Authorization")).isNull();
        }
    }

    @Test
    @DisplayName("a WebIdentity code exchange signs aud = the token endpoint, no Basic")
    void aWebIdentityCodeExchangeSignsAudTheTokenEndpointNoBasic(@TempDir Path dir) throws Exception {
        try (StubZone zone = zone()) {
            AuthorizationCodeClient.builder(zone.issuer())
                    .credential(WebIdentity.builder()
                            .keyId("kid-20")
                            .storageDir(dir)
                            .clientId("web-app")
                            .build())
                    .build()
                    .exchangeCode("c", "v".repeat(43), REDIRECT);

            StubZone.RecordedRequest request =
                    zone.requests(StubZone.TOKEN_PATH).get(0);
            String assertion = request.formParams().get("client_assertion").get(0);
            assertThat(JWSObject.parse(assertion).getPayload().toJSONObject())
                    .containsEntry("aud", zone.url(StubZone.TOKEN_PATH).toString());
            assertThat(request.formParams())
                    .containsEntry("client_assertion_type", List.of(WebIdentity.ASSERTION_TYPE));
            assertThat(request.header("Authorization")).isNull();
        }
    }

    @Test
    @DisplayName("a client authentication failure is returned as is, with no token request")
    void aClientAuthenticationFailureIsReturnedAsIsWithNoTokenRequest() {
        WorkloadIdentityRuntimeException failure =
                new WorkloadIdentityRuntimeException("token file gone", "file", null);
        try (StubZone zone = zone()) {
            AuthorizationCodeClient client = AuthorizationCodeClient.builder(zone.issuer())
                    .credential(WorkloadIdentity.builder(() -> {
                                throw failure;
                            })
                            .clientId("app-cred-1")
                            .build())
                    .build();

            assertThatThrownBy(() -> client.exchangeCode("c", "v".repeat(43), REDIRECT))
                    .isSameAs(failure);
            assertThat(zone.requests(StubZone.TOKEN_PATH)).isEmpty();
        }
    }

    @Test
    @DisplayName("a WorkloadIdentity without client_id is a configuration error before any request")
    void aWorkloadIdentityWithoutClientIdIsAConfigurationErrorBeforeAnyRequest() {
        try (StubZone zone = zone()) {
            assertThatThrownBy(
                            () -> AuthorizationCodeClient.builder(zone.issuer()).credential(WorkloadIdentity.of(() -> {
                                throw new AssertionError("the source is not called");
                            })))
                    .isExactlyInstanceOf(ConfigurationException.class)
                    .hasMessageContaining("clientId is required for interactive grants");
            assertThat(zone.requests()).isEmpty();
        }
    }

    @Test
    @DisplayName(
            "authorize sends caller scopes or preserves endpoint scope, and sign-in reports granted scopes")
    void authorizeSendsCallerScopesOrPreservesEndpointScopeAndSignInReportsGrantedScopes() {
        record Request(List<String> scopes, String endpointQuery, List<String> expectedScope) {}
        for (Request request : List.of(
                new Request(List.of("openid", "offline_access"), "", List.of("openid offline_access")),
                new Request(List.of("openid"), "?scope=openid%20offline_access", List.of("openid")),
                new Request(List.of(), "", List.of()),
                new Request(List.of(), "?scope=openid%20offline_access", List.of("openid offline_access")))) {
            try (StubZone zone = zone()) {
                URI endpoint = URI.create(zone.url(StubZone.AUTHORIZE_PATH) + request.endpointQuery());
                zone.respond(
                        "GET",
                        StubZone.DISCOVERY_PATH,
                        200,
                        "{\"issuer\":\"" + zone.issuer() + "\",\"token_endpoint\":\"" + zone.url(StubZone.TOKEN_PATH)
                                + "\",\"authorization_endpoint\":\"" + endpoint + "\"}");
                AuthorizationCodeClient client = client(zone);
                URI authorize = AuthorizationCodeClient.buildAuthorizeUrl(
                        endpoint, "my-cli", REDIRECT, Pkce.generate(), "state", request.scopes(), List.of());
                WebAppFlow flow = client.begin(REDIRECT, request.scopes(), List.of());
                assertAuthorizeScope(authorize, request.expectedScope());
                assertAuthorizeScope(flow.url(), request.expectedScope());

                TokenResponse foreground = client.complete(
                        Map.of("code", "code", "state", flow.state()), flow.state(), flow.codeVerifier(), REDIRECT);
                assertThat(foreground.refreshToken()).isEqualTo("rt-2");
                assertThat(foreground.scope()).containsExactly("openid");

                boolean offline = request.expectedScope().equals(List.of("openid offline_access"));
                if (offline) {
                    zone.respond(
                            "POST",
                            StubZone.TOKEN_PATH,
                            200,
                            "{\"access_token\":\"at\",\"scope\":\"openid offline_access\"}");
                }
                AuthorizationCodeClient.Loopback.Builder options = AuthorizationCodeClient.Loopback.builder()
                        .browser(url -> {
                            assertAuthorizeScope(url, request.expectedScope());
                            Map<String, List<String>> params = query(url);
                            get(URI.create(params.get("redirect_uri").get(0) + "?code=browser-code&state="
                                    + params.get("state").get(0)));
                        });
                if (!request.scopes().isEmpty()) {
                    options.scopes(request.scopes().toArray(String[]::new));
                }
                TokenResponse signedIn = client.authenticate(options.build());
                if (offline) {
                    assertThat(signedIn.refreshToken()).isNull();
                    assertThat(signedIn.scope()).containsExactly("openid", "offline_access");
                } else {
                    assertThat(signedIn.refreshToken()).isEqualTo("rt-2");
                    assertThat(signedIn.scope()).containsExactly("openid");
                }
            }
        }
    }

    @Test
    @DisplayName("refresh sends only explicit scopes and leaves omitted response scope unset")
    void refreshSendsOnlyExplicitScopesAndLeavesOmittedResponseScopeUnset() {
        try (StubZone zone = zone()) {
            AuthorizationCodeClient client = client(zone);
            zone.respond(
                    "POST",
                    StubZone.TOKEN_PATH,
                    200,
                    "{\"access_token\":\"at\",\"refresh_token\":\"rt\",\"scope\":\"openid offline_access\"}");
            TokenResponse grant = client.exchangeCode("code", "verifier", REDIRECT);
            zone.respond(
                    "POST", StubZone.TOKEN_PATH, 200, "{\"access_token\":\"renewed\",\"refresh_token\":\"rotated\"}");

            for (List<String> scopes :
                    List.of(List.of("offline_access"), List.of("openid", "offline_access"), List.<String>of())) {
                TokenResponse refreshed = client.refresh(grant.refreshToken(), List.of(), scopes);
                assertThat(refreshed.accessToken()).isEqualTo("renewed");
                assertThat(refreshed.refreshToken()).isEqualTo("rotated");
                assertThat(refreshed.scope()).isNull();
            }
            List<StubZone.RecordedRequest> requests = zone.requests(StubZone.TOKEN_PATH);
            assertThat(requests.get(1).formParams()).containsEntry("scope", List.of("offline_access"));
            assertThat(requests.get(2).formParams()).containsEntry("scope", List.of("openid offline_access"));
            assertThat(requests.get(3).formParams()).doesNotContainKey("scope");

            zone.respond("POST", StubZone.TOKEN_PATH, 200, "{\"access_token\":\"renewed\",\"scope\":\"openid\"}");
            assertThat(client.refresh(grant.refreshToken(), List.of(), List.of())
                            .scope())
                    .containsExactly("openid");
        }
    }

    @Test
    @DisplayName("high-level flow: the loopback server receives the redirect and the code is exchanged")
    void loopbackFlow() {
        try (StubZone zone = zone()) {
            List<URI> opened = new ArrayList<>();
            TokenResponse token = client(zone)
                    .authenticate(AuthorizationCodeClient.Loopback.builder()
                            .scopes("openid")
                            .resources(URI.create("https://ledger.example"))
                            .browser(url -> {
                                opened.add(url);
                                Map<String, List<String>> query = query(url);
                                // The zone's redirect, as a browser would follow it.
                                get(URI.create(query.get("redirect_uri").get(0) + "?code=browser-code&state="
                                        + query.get("state").get(0)));
                            })
                            .build());

            assertThat(token.accessToken()).isEqualTo("at");
            assertThat(opened).hasSize(1);
            Map<String, List<String>> form =
                    zone.requests(StubZone.TOKEN_PATH).get(0).formParams();
            assertThat(form).containsEntry("code", List.of("browser-code"));
            assertThat(form.get("redirect_uri").get(0))
                    .startsWith("http://127.0.0.1:")
                    .endsWith("/callback");
        }
    }

    @Test
    @DisplayName("high-level flow: no redirect within the timeout is an interaction timeout")
    void loopbackTimeout() {
        try (StubZone zone = zone()) {
            assertThatThrownBy(() -> client(zone)
                            .authenticate(AuthorizationCodeClient.Loopback.builder()
                                    .timeout(Duration.ofMillis(200))
                                    .browser(url -> {})
                                    .build()))
                    .isInstanceOf(InteractionTimeoutException.class);
            assertThat(zone.requests(StubZone.TOKEN_PATH)).isEmpty();
        }
    }

    private static StubZone zone() {
        StubZone zone = StubZone.start().serveDiscovery();
        zone.respond("POST", StubZone.TOKEN_PATH, 200, TOKENS);
        return zone;
    }

    private static WorkloadIdentity workload() {
        return WorkloadIdentity.builder(() -> "platform-token")
                .clientId("app-cred-1")
                .build();
    }

    private static AuthorizationCodeClient client(StubZone zone) {
        return AuthorizationCodeClient.builder(zone.issuer()).clientId("my-cli").build();
    }

    static Map<String, List<String>> query(URI url) {
        Map<String, List<String>> params = new LinkedHashMap<>();
        for (String pair : url.getRawQuery().split("&")) {
            int eq = pair.indexOf('=');
            params.computeIfAbsent(
                            URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8), k -> new ArrayList<>())
                    .add(URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
        }
        return params;
    }

    private static void assertAuthorizeScope(URI url, List<String> expectedScope) {
        if (expectedScope.isEmpty()) {
            assertThat(query(url)).doesNotContainKey("scope");
        } else {
            assertThat(query(url)).containsEntry("scope", expectedScope);
        }
    }

    private static void get(URI url) {
        try {
            HttpClient.newHttpClient()
                    .send(HttpRequest.newBuilder(url).GET().build(), HttpResponse.BodyHandlers.discarding());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
