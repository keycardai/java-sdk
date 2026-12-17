# keycard-oauth

OAuth 2.0 for Keycard zones: token exchange (RFC 8693), client credentials, authorization code
with PKCE and refresh, token revocation (RFC 7009), token introspection (RFC 7662), the device
authorization grant (RFC 8628), dynamic client registration (RFC 7591), discovery (RFC 8414),
UserInfo, JWT signing and verification with a cached JWKS keyring, and the `AccessContext` that
holds per-resource results. Its runtime dependencies are Nimbus JOSE + JWT and Bouncy Castle.

```kotlin
implementation("ai.keycard:keycard-oauth:0.1.0")
```

## Exchange a user's token for a downstream resource

```java
URI zone = URI.create("https://acme.keycard.cloud");
TokenExchangeClient exchange = TokenExchangeClient.builder(zone)
        .credential(ClientSecret.of(clientId, clientSecret))
        .build();
TokenResponse token = exchange.exchangeToken(userAccessToken, URI.create("https://api.example.com"));
```

The issued token's `sub` is still the user, and the zone records your application in `act`.

## Send requests with exchanged tokens

A token's `token_type` says how to send it: `Bearer`, `Basic`, or, for an API key or password
the zone stores, `Keycard-API-Key` or `Keycard-Password` with a `method` that names the header,
query parameter or cookie. `AccessContext.httpClient()` returns a `java.net.http.HttpClient` that
sends each token to the resource it was granted for, in that form:

```java
AccessContext access = new AccessContext(Map.of("https://api.example.com", token));
HttpResponse<String> response = access.httpClient()
        .send(HttpRequest.newBuilder(URI.create("https://api.example.com/v1/items")).build(),
                HttpResponse.BodyHandlers.ofString());
```

The client follows redirects itself. It sends the credential only while every hop stays under
the resource. It refuses an `http` resource that is not loopback, a path with a `.` or `..`
segment, and a redirect to another origin from a request with the credential. Each refusal throws a
`CredentialPlacementException` with a `reason()`, and the client does not send the request. Use
`access.httpClientBuilder()` to set a base client, for a proxy or mTLS, or stricter rules.

`TokenPresentation.of(token)` returns the headers, query parameters and cookies without sending
anything. If you send them yourself, check every redirect hop with
`TokenPresentation.defaultAllowRedirect(from, to)` or a stricter rule.

## Get tokens from the local Keycard agent

A process running under `keycard run`, or beside a `keycard agent` daemon, can get a token for a
resource with no application credential. The agent mints it with the developer's own session and
asks a human to approve each new request:

```java
AgentTokenSource source = AgentTokenSource.builder().workload("incident-digest").build();
TokenResponse token = source.resourceToken("https://api.github.com", List.of("repo"));
```

The source finds the agent through `KEYCARD_SOCKET`, which `keycard run` sets, or the daemon's
default socket, and sets no timeout: the first request for an approval waits for the human, so
interrupt the thread to stop waiting. A refusal is an `AgentException`; branch on it with
`AgentException.isDeclined(e)` and the other predicates.

`ResourceTransport` is a `KeycardHttpTransport` that sets the source's token on every request to
one resource's origin, and sends requests to any other origin unchanged:

```java
KeycardHttpTransport github = ResourceTransport.builder()
        .source(source)
        .resource("https://api.github.com")
        .build();
```

## Credentials

| Credential | Use it when |
| --- | --- |
| `ClientSecret.of(id, secret)` | You have a registered client id and secret. `ClientSecret.perZone(...)` holds one pair per zone. |
| `WorkloadIdentity.builder(source).clientId(id)` | The platform gives the workload a token: a projected Kubernetes service-account token, an EKS or AKS token file, GCP metadata, the Fly.io Machines API (`FlyTokenSource`), or a SPIFFE JWT-SVID (see `keycard-spiffe`). |
| `WebIdentity.builder().clientId(id)` | The workload can keep a key. It generates an RSA key on first use and signs `private_key_jwt` assertions; publish `publicJwks()` for the zone. |
| `CredentialDiscovery.discover(System.getenv())` | You want the same build to pick its credential from `KEYCARD_*` variables, from a laptop secret to a cluster token file. |

## Verify inbound tokens

```java
TokenVerifier verifier = TokenVerifier.builder(zone)
        .audiences("https://mcp.example.com")
        .build();
AccessToken caller = verifier.verifyToken(bearerToken);   // throws InvalidTokenException
```

Verification defaults to `RS256`. Pass the full allowlist to `algorithms(...)` to opt into
`ES256` or `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`, retaining `RS256` if needed.
ML-DSA works on Java 17 and newer through Bouncy Castle's lightweight API without
registering a JCA provider.

For a servlet application, `keycard-mcp` wraps this in a filter; for Spring Boot,
`keycard-spring-boot-starter` plugs it into Spring Security.

## Sign a user in

```java
AuthorizationCodeClient auth = AuthorizationCodeClient.builder(zone).clientId(cliClientId).build();
TokenResponse tokens = auth.authenticate(AuthorizationCodeClient.Loopback.builder()
        .resources(URI.create("https://api.example.com"))
        .build());   // opens the browser, waits on 127.0.0.1
```

On a machine with no browser, `DeviceAuthorizationClient` runs the device grant:
`requestDeviceAuthorization(...)`, show the user code, then `pollUntilDone(...)`.

## Revoke a token

```java
TokenRevocationClient revocation = TokenRevocationClient.builder(zone)
        .credential(ClientSecret.of(clientId, clientSecret))
        .build();
revocation.revokeToken(refreshToken);
```

Revoking a Keycard refresh token revokes its session. Pass already discovered metadata to
`builder(metadata)` to skip discovery.

## Introspect a token

```java
TokenIntrospectionClient introspection = TokenIntrospectionClient.builder(zone)
        .credential(ClientSecret.of(clientId, clientSecret))
        .build();
TokenIntrospection result = introspection.introspectToken(accessToken);
```

An inactive token returns a `TokenIntrospection` with `active() == false` rather than throwing.
The client never caches introspection results. Pass already discovered metadata to
`builder(metadata)` to skip discovery.

## Authorization server URLs

Issuers and authorization server endpoints must use HTTPS. HTTP is allowed only for
`localhost`, an IPv4 address in `127.0.0.0/8`, or IPv6 `::1`. This also applies to
the authorization endpoint used for browser sign-in and to metadata passed directly
to a client. An invalid issuer throws `ConfigurationException` before discovery,
and an invalid endpoint throws it before that endpoint is used.

## Errors

Every failure is a `KeycardException` with `retryable()`. `OAuthErrorException` carries the
OAuth `error` code, `NetworkException` and `HttpStatusException` (429 and 5xx) are retryable,
and a `ConfigurationException` is never retryable. No request is retried for you, and every request is
bounded by a timeout (10 seconds by default, `fetchTimeout(...)` on each builder).

Javadoc: <https://javadoc.io/doc/ai.keycard/keycard-oauth>
