# Java SDK conformance report

Java SDK test coverage as of November 10, 2026. Written by hand
from the suites in this repo; every number below is reproducible with the commands in the last
section.

## Summary

| | |
| --- | --- |
| Modules | `keycard-oauth`, `keycard-spiffe`, `keycard-mcp`, `keycard-a2a`, `keycard-spring-boot-starter` |
| Deferred capabilities | See Deliberate exclusions below. |
| Unit tests | 741, in 41 suites; 32 are conformance suites grouped by behavior |
| Live-zone scenarios | Last run November 10, 2026: 42 passing, 5 failing on zone behavior that differs from expectations, 7 not run (listed below). The templates eval now runs some of these scenarios live (listed below). |
| Example selftests | 3 in CI, with no zone: an MCP Java SDK servlet server (12 checks), a Spring AI MCP server (9), and A2A delegation with agent B on a2a-java (10) |
| Java versions | 17, 21 and 25 in CI; bytecode is `--release 17` |
| Checks | `-Xlint:all -Werror`, Javadoc `-Xdoclint:all -Werror`, Spotless (Palantir) |

Each conformance test describes the behavior it verifies, including Java-specific construction errors and edge cases.

## Coverage

### keycard-oauth

| Capability | Suite | Tests |
| --- | --- | --- |
| `base` (retryability, metadata caching, bounded requests) | `BaseRetryabilityConformanceTest`, `BaseMetadataCachingConformanceTest`, `BaseBoundedRequestsConformanceTest` | 33 |
| authorization server discovery | `AuthorizationServerDiscoveryConformanceTest` | 17 |
| client credentials | `ClientCredentialsConformanceTest` | 27 |
| token exchange | `TokenExchangeConformanceTest`, `ActorTokenSourceTest` | 39 |
| authorization code pkce | `AuthorizationCodePkceConformanceTest` | 25 |
| credential placement | `CredentialPlacementConformanceTest`, `RequestUrisTest` | 166 |
| userinfo | `UserInfoConformanceTest` | 5 |
| device authorization | `DeviceAuthorizationConformanceTest` | 35 |
| dynamic client registration | `DynamicClientRegistrationConformanceTest` | 6 |
| client secret | `ClientSecretConformanceTest` | 10 |
| workload identity | `WorkloadIdentityConformanceTest` | 32 |
| web identity | `WebIdentityConformanceTest` | 15 |
| credential discovery | `CredentialDiscoveryConformanceTest` | 25 |
| jwt signing and verification | `JwtSigningAndVerificationConformanceTest` | 16 |
| jwks caching | `JwksCachingConformanceTest` | 27 |
| access context | `AccessContextConformanceTest`, `AccessContextHttpClientConformanceTest` | 85 |
| impersonation | `ImpersonationConformanceTest` | 5 |
| multi zone support | `MultiZoneSupportConformanceTest` | 7 |

### keycard-spiffe

| Capability | Suite | Tests |
| --- | --- | --- |
| workload identity (SPIFFE source) | `SpiffeJwtSvidSourceTest` | 9 |

### keycard-mcp

| Capability | Suite | Tests |
| --- | --- | --- |
| bearer token verification middleware | `BearerTokenVerificationMiddlewareConformanceTest` | 20 |
| oauth metadata endpoints | `OAuthMetadataEndpointsConformanceTest` | 8 |
| route level auth gating | `RouteLevelAuthGatingConformanceTest` | 5 |
| grant decorator | `GrantDecoratorConformanceTest` | 10 |

### keycard-a2a

| Capability | Suite | Tests |
| --- | --- | --- |
| a2a delegation | `A2aDelegationConformanceTest` | 21 |

### keycard-spring-boot-starter

| Capability | Suite | Tests |
| --- | --- | --- |
| Bearer authentication, metadata, and grants | `KeycardStarterConformanceTest` | 35 |

## Live-zone results

A historical record: the last live run, on November 10, 2026, against one sandbox zone. The
engine application authenticated with a v2 token credential and SPIRE JWT-SVIDs unless noted; the subject token was a real user's, from the loopback sign-in.

This repo carries no live drivers. The Template Eval in
[keycardai/templates](https://github.com/keycardai/templates) runs `mcp-server-java`,
`mcp-delegated-access-java`, `mcp-server-java-spring-ai` and `a2a-delegation-java` against a real
zone, and those templates exercise these scenarios live:

- authorization-server-discovery
- bearer-token-verification-middleware
- oauth-metadata-endpoints
- token-exchange, through the grant and `DelegationClient`
- access-context / grant-decorator
- a2a-delegation

Every other scenario in the table is now covered only by its conformance suite against `StubZone`.
The scenarios under Manual checks also need a person or outside infrastructure to run live.

| Capability | Scenario | Result |
| --- | --- | --- |
| authorization-server-discovery | discover a live zone | pass |
| jwks-caching | resolve a live `kid`, second call cached | pass |
| jwks-caching / jwt-signing-and-verification | verify a real token twice from the cached key | pass |
| jwt-signing-and-verification | a `private_key_jwt` assertion accepted (WebIdentity) | pass |
| token-exchange | exchange a user token for a resource | pass |
| token-exchange | a malformed subject token | **fail**: `invalid_request`, expected `invalid_grant` (finding 1) |
| token-exchange | an unregistered resource is `invalid_target` | pass |
| workload-identity | exchange with a valid platform token (file and Workload API) | pass |
| workload-identity | a wrong-audience platform token is `invalid_client` | pass |
| client-credentials | the engine's own token | pass |
| client-credentials | an invalid secret is `invalid_client` | pass |
| client-secret | exchange with a valid and an invalid secret | pass |
| web-identity | exchange with the registered key | pass |
| web-identity | an unregistered key is `invalid_client` | pass |
| credential-discovery | a client secret from the environment exchanges | pass |
| credential-discovery | a token file from the environment exchanges | pass |
| dynamic-client-registration | register a public client | pass |
| dynamic-client-registration | invalid metadata is refused | **fail**: accepted (finding 4) |
| impersonation | `sub` is the user, no `act` | **fail**: `act` names the impersonating app (finding 2) |
| impersonation | a client without permission | **fail**: `access_denied`, expected `unauthorized_client` (finding 3) |
| impersonation | the downstream verifier sees the user | pass |
| userinfo | an invalid token is `invalid_token` | pass |
| bearer-token-verification-middleware | a real token through the servlet filter | pass |
| bearer-token-verification-middleware | a token for another audience is refused | pass |
| oauth-metadata-endpoints | RFC 9728 metadata and the RFC 8414 proxy | pass |
| access-context / grant-decorator | grant succeeds, one failing resource is partial (servlet and Spring) | pass |
| authorization-code-pkce | full loopback sign-in | pass |
| device-authorization | a person confirms; tokens with `refresh_token` and `id_token` | pass, as a public client (finding 6) |
| device-authorization | another client, unknown resource, refresh for one resource, WebIdentity | pass |
| a2a-delegation | B sees the user and agent A in `act` | pass |
| a2a-delegation | C sees `act` naming B over A | **fail**: the chain is replaced (finding 5) |
| token-exchange (actor tokens) | actor nests over a prior chain; without an actor token the chain is replaced | pass |

Not run: reusing an authorization code, requesting UserInfo with a token for its resource,
interactive denial or expiration of a device code, checking route scopes, and using multiple zones.
A separate device authorization test covered denial by a policy denial on the confirmation page, which ended the poll with `access_denied`.

### Manual checks

These scenarios need a person, a SPIRE agent, or a public tunnel serving the JWKS to run live. They
have no driver: a live check is manual, against a zone set up by hand. Their conformance suites
cover them hermetically.

| Scenario | Hermetic coverage |
| --- | --- |
| Device authorization: a person confirms or denies a code | `DeviceAuthorizationConformanceTest` |
| WebIdentity with registered and unregistered keys, including device authorization | `WebIdentityConformanceTest`, `JwtSigningAndVerificationConformanceTest`, `DeviceAuthorizationConformanceTest` |
| Workload identity through the SPIFFE Workload API | `WorkloadIdentityConformanceTest`, `SpiffeJwtSvidSourceTest` |

## Live-zone findings

Found by implementing the contracts from scratch and running them live. None are Java-specific.

1. **A malformed subject token is `invalid_request`, not the expected `invalid_grant`.** The Ruby
   report recorded the same. The live test expects `invalid_grant`.
2. **Impersonated tokens now carry `act`.** The zone names the impersonating application
   (`act={sub=urn:app:java-sdk-engine, sub_profile=app}`). The Ruby live test previously found no `act`.
3. **Impersonating without access is `access_denied`, not `unauthorized_client`.** In this zone
   any application with a dependency on the resource may impersonate; a client without one is
   refused by policy rather than by client registration.
4. **Dynamic client registration accepts malformed metadata and confidential clients.** The zone registered a
   client whose `redirect_uris` held `"not a url"`, and registered a confidential
   `client_secret_basic` client with a secret, although svc-iam documents public clients only.
5. **A2A exchanges without an actor token replace the `act` chain.** The zone
   replaces `act` with the latest caller when an exchange has no `actor_token`, and no SDK's A2A
   path sends one, so a second delegation hop does not preserve the prior actor.
6. **The device confirmation page can't resolve v2 workload credentials.** The verify page looks
   the client up among provider-less credentials only and shows "Invalid or expired code". svc-sts
   #861 changes that lookup. Until it ships, the device test runs as a public client.
7. **Device tokens carry the first resource only.** With two resources and `openid`, the poll's
   access token had `aud` of the first resource and the UserInfo resource;
   the test expected every requested resource in `aud`. Refreshing for the second
   resource works.

## Deliberate exclusions

| Capability | Why |
| --- | --- |
| eks workload identity | A deprecated alias of `workload-identity` in the sibling SDKs. Java is new and ships no deprecated surface; `FileTokenSource` covers the same discovery list. |
| per user token cache | Bound to `@keycardai/cloudflare`. Java's token cache (SDK-54) is deferred. |
| as itself | Implemented by agent-framework integrations; Java's (Spring AI, LangChain4j) start on customer demand. |

## Idiom decisions

Java's expression choices and their reasons are in [idiom-profile.md](idiom-profile.md):
sync and blocking APIs (virtual threads give cheap blocking), builders and records, unchecked
exceptions rooted at `KeycardException` with a final `retryable()`, `java.net.http` behind a
transport interface, Nimbus for classical JWTs and Bouncy Castle's lightweight API for ML-DSA,
no Jackson in the core,
thread interruption for cancellation, and a separate `ClientAuthenticator` interface for
client authentication.

## Reproducing

```sh
./gradlew build                                  # 813 tests, lint, Javadoc, formatting
examples/mcp-server-servlet/bin/selftest         # no zone needed
examples/mcp-server-spring-ai/bin/selftest
examples/a2a-delegation/bin/selftest
```

The live rows run in the Template Eval in
[keycardai/templates](https://github.com/keycardai/templates); its
[eval README](https://github.com/keycardai/templates/blob/main/eval/README.md) covers running it
against a zone. The scenarios under Manual checks have no driver.
