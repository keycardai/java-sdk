package ai.keycard.oauth.conformance;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import ai.keycard.oauth.ClientSecret;
import ai.keycard.oauth.Credential;
import ai.keycard.oauth.CredentialDiscovery;
import ai.keycard.oauth.CredentialDiscoveryException;
import ai.keycard.oauth.CredentialDiscoveryException.Reason;
import ai.keycard.oauth.FileKeyStorage;
import ai.keycard.oauth.FileTokenSource;
import ai.keycard.oauth.WebIdentity;
import ai.keycard.oauth.WorkloadIdentity;
import ai.keycard.oauth.WorkloadIdentityConfigurationException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class CredentialDiscoveryConformanceTest {

    @TempDir
    Path dir;

    @Test
    @DisplayName("client id and secret build a ClientSecret")
    void clientIdAndSecretBuildAClientSecret() {
        Credential credential = discover(env("KEYCARD_CLIENT_ID", "cid", "KEYCARD_CLIENT_SECRET", "sec"));
        assertThat(credential)
                .isInstanceOfSatisfying(
                        ClientSecret.class,
                        c -> assertThat(c.clientId(URI.create("https://z"))).isEqualTo("cid"));
    }

    @Test
    @DisplayName("each token-file variable alone builds a WorkloadIdentity without a client id")
    void eachTokenFileVariableAloneBuildsAWorkloadIdentityWithoutAClientId() throws Exception {
        for (String variable : FileTokenSource.DISCOVERY_VARIABLES) {
            Credential credential = discover(env(variable, tokenFile("t").toString()));
            assertThat(credential)
                    .as(variable)
                    .isInstanceOfSatisfying(
                            WorkloadIdentity.class,
                            w -> assertThat(w.clientId()).isNull());
        }
    }

    @Test
    @DisplayName("an empty environment is absent")
    void anEmptyEnvironmentIsAbsent() {
        assertReason(env(), Reason.ABSENT);
    }

    @Test
    @DisplayName("a secret without an id is incomplete")
    void aSecretWithoutAnIdIsIncomplete() {
        assertReason(env("KEYCARD_CLIENT_SECRET", "sec"), Reason.INCOMPLETE);
    }

    @Test
    @DisplayName("a client secret and a token file are ambiguous, naming both")
    void aClientSecretAndATokenFileAreAmbiguousNamingBoth() throws Exception {
        CredentialDiscoveryException e = assertReason(
                env(
                        "KEYCARD_CLIENT_ID",
                        "cid",
                        "KEYCARD_CLIENT_SECRET",
                        "sec",
                        "AWS_WEB_IDENTITY_TOKEN_FILE",
                        tokenFile("t").toString()),
                Reason.AMBIGUOUS);
        assertThat(e.resolvable()).containsExactly("client_secret", "workload_identity");
        assertThat(e.getMessage()).contains("KEYCARD_APPLICATION_CREDENTIAL_TYPE");
    }

    @Test
    @DisplayName("the selector picks among all three, and the legacy alias builds workload identity")
    void theSelectorPicksAmongAllThreeAndTheLegacyAliasBuildsWorkloadIdentity() throws Exception {
        Map<String, String> all = env(
                "KEYCARD_CLIENT_ID",
                "cid",
                "KEYCARD_CLIENT_SECRET",
                "sec",
                "AWS_WEB_IDENTITY_TOKEN_FILE",
                tokenFile("t").toString(),
                "KEYCARD_WEB_IDENTITY_KEY_STORAGE_DIR",
                dir.toString());
        assertThat(discover(with(all, "client_secret"))).isInstanceOf(ClientSecret.class);
        assertThat(discover(with(all, "workload_identity"))).isInstanceOf(WorkloadIdentity.class);
        assertThat(discover(with(all, "eks_workload_identity"))).isInstanceOf(WorkloadIdentity.class);
        assertThat(discover(with(all, "web_identity"))).isInstanceOf(WebIdentity.class);
    }

    @Test
    @DisplayName("an unknown selector is unknown_type, listing the canonical values")
    void anUnknownSelectorIsUnknownTypeListingTheCanonicalValues() {
        CredentialDiscoveryException e =
                assertReason(env("KEYCARD_APPLICATION_CREDENTIAL_TYPE", "magic"), Reason.UNKNOWN_TYPE);
        assertThat(e.getMessage())
                .contains("client_secret")
                .contains("workload_identity")
                .contains("web_identity");
    }

    @Test
    @DisplayName("the unknown-type check runs before any other")
    void theUnknownTypeCheckRunsBeforeAnyOther() {
        assertReason(
                env(
                        "KEYCARD_APPLICATION_CREDENTIAL_TYPE",
                        "magic",
                        "KEYCARD_CLIENT_ID",
                        "cid",
                        "KEYCARD_CLIENT_SECRET",
                        "sec"),
                Reason.UNKNOWN_TYPE);
    }

    @Test
    @DisplayName("selecting client_secret without the secret is not satisfiable")
    void selectingClientSecretWithoutTheSecretIsNotSatisfiable() {
        assertReason(
                env("KEYCARD_APPLICATION_CREDENTIAL_TYPE", "client_secret", "KEYCARD_CLIENT_ID", "cid"),
                Reason.NOT_SATISFIABLE);
    }

    @Test
    @DisplayName("selecting workload_identity without a token file is not satisfiable")
    void selectingWorkloadIdentityWithoutATokenFileIsNotSatisfiable() {
        assertReason(env("KEYCARD_APPLICATION_CREDENTIAL_TYPE", "workload_identity"), Reason.NOT_SATISFIABLE);
    }

    @Test
    @DisplayName("a token file plus a client id alone attaches the id to the workload identity")
    void aTokenFilePlusAClientIdAloneAttachesTheIdToTheWorkloadIdentity() throws Exception {
        Credential credential =
                discover(env("AZURE_FEDERATED_TOKEN_FILE", tokenFile("t").toString(), "KEYCARD_CLIENT_ID", "cid"));
        assertThat(credential)
                .isInstanceOfSatisfying(
                        WorkloadIdentity.class, w -> assertThat(w.clientId()).isEqualTo("cid"));
    }

    @Test
    @DisplayName("a client id alone is absent")
    void aClientIdAloneIsAbsent() {
        assertReason(env("KEYCARD_CLIENT_ID", "cid"), Reason.ABSENT);
    }

    @Test
    @DisplayName("with several token files, the first in discovery order wins")
    void withSeveralTokenFilesTheFirstInDiscoveryOrderWins() throws Exception {
        Path keycard = tokenFile("keycard");
        Path aws = tokenFile("aws");
        Files.writeString(keycard, "keycard.payload.signature");
        Credential credential = discover(env(
                "KEYCARD_APPLICATION_CREDENTIAL_TYPE", "eks_workload_identity",
                "AWS_WEB_IDENTITY_TOKEN_FILE", aws.toString(),
                "KEYCARD_EKS_WORKLOAD_IDENTITY_TOKEN_FILE", keycard.toString()));
        URI issuer = URI.create("https://z");
        assertThat(credential)
                .isInstanceOfSatisfying(
                        WorkloadIdentity.class,
                        workload -> assertThat(workload.authenticate(issuer, issuer.resolve("/token"))
                                        .formFields())
                                .containsEntry("client_assertion", "keycard.payload.signature"));
        assertThat(credential.toString()).doesNotContain(keycard.toString(), aws.toString());
    }

    @Test
    @DisplayName("a missing token file is the workload-identity configuration error")
    void aMissingTokenFileIsTheWorkloadIdentityConfigurationError() {
        assertThatThrownBy(() -> discover(
                        env("AWS_WEB_IDENTITY_TOKEN_FILE", dir.resolve("nope").toString())))
                .isInstanceOf(WorkloadIdentityConfigurationException.class)
                .isNotInstanceOf(CredentialDiscoveryException.class);
    }

    @Test
    @DisplayName("discovery reads the mapping it's given, not the process environment")
    void discoveryReadsTheMappingItSGivenNotTheProcessEnvironment() {
        assertReason(Map.of(), Reason.ABSENT);
    }

    @Test
    @DisplayName("the storage directory builds a WebIdentity named after the server")
    void theStorageDirectoryBuildsAWebIdentityNamedAfterTheServer() throws Exception {
        Credential credential = CredentialDiscovery.discover(
                env("KEYCARD_WEB_IDENTITY_KEY_STORAGE_DIR", dir.toString()), "Payments API");
        assertThat(credential).isInstanceOfSatisfying(WebIdentity.class, w -> {
            assertThat(w.keyId()).isEqualTo("payments-api");
            w.publicJwks();
        });
        assertThat(dir.resolve("payments-api.pem")).exists();
    }

    @Test
    @DisplayName("the server name is optional")
    void theServerNameIsOptional() {
        assertThat(discover(env("KEYCARD_WEB_IDENTITY_KEY_STORAGE_DIR", dir.toString())))
                .isInstanceOf(WebIdentity.class);
    }

    @Test
    @DisplayName("a client secret and a storage directory are ambiguous")
    void aClientSecretAndAStorageDirectoryAreAmbiguous() {
        CredentialDiscoveryException e = assertReason(
                env(
                        "KEYCARD_CLIENT_ID",
                        "cid",
                        "KEYCARD_CLIENT_SECRET",
                        "sec",
                        "KEYCARD_WEB_IDENTITY_KEY_STORAGE_DIR",
                        dir.toString()),
                Reason.AMBIGUOUS);
        assertThat(e.resolvable()).containsExactly("client_secret", "web_identity");
    }

    @Test
    @DisplayName("a token file and a storage directory are ambiguous")
    void aTokenFileAndAStorageDirectoryAreAmbiguous() throws Exception {
        CredentialDiscoveryException e = assertReason(
                env(
                        "AWS_WEB_IDENTITY_TOKEN_FILE",
                        tokenFile("t").toString(),
                        "KEYCARD_WEB_IDENTITY_KEY_STORAGE_DIR",
                        dir.toString()),
                Reason.AMBIGUOUS);
        assertThat(e.resolvable()).containsExactly("workload_identity", "web_identity");
    }

    @Test
    @DisplayName("selecting web_identity without a directory uses the default storage")
    void selectingWebIdentityWithoutADirectoryUsesTheDefaultStorage() {
        Credential credential = discover(env("KEYCARD_APPLICATION_CREDENTIAL_TYPE", "web_identity"));
        assertThat(credential)
                .isInstanceOfSatisfying(
                        WebIdentity.class,
                        identity -> assertThat(identity.toString())
                                .contains(FileKeyStorage.class.getName())
                                .doesNotContain("server_keys"));
        assertThat(credential)
                .extracting("storage")
                .isInstanceOfSatisfying(
                        FileKeyStorage.class,
                        storage -> assertThat(storage.dir()).isEqualTo(FileKeyStorage.DEFAULT_DIR));
    }

    @Test
    @DisplayName("a mapping holding only the storage directory builds a WebIdentity over it")
    void aMappingHoldingOnlyTheStorageDirectoryBuildsAWebIdentityOverIt() {
        Credential credential = discover(env("KEYCARD_WEB_IDENTITY_KEY_STORAGE_DIR", dir.toString()));
        assertThat(credential).isInstanceOfSatisfying(WebIdentity.class, identity -> {
            identity.publicJwks();
            assertThat(dir.resolve(identity.keyId() + ".pem")).isRegularFile();
            assertThat(identity.toString()).doesNotContain(dir.toString());
        });
    }

    @Test
    @DisplayName("an empty mapping is absent")
    void anEmptyMappingIsAbsent() {
        CredentialDiscoveryException e = assertReason(new HashMap<>(), Reason.ABSENT);
        assertThat(e.resolvable()).isEmpty();
        assertThat(e.retryable()).isFalse();
    }

    @Test
    @DisplayName("inferred and explicitly selected WebIdentity credentials carry the client id")
    void inferredAndExplicitlySelectedWebIdentityCredentialsCarryTheClientId() {
        for (Map<String, String> environment : webIdentityEnvironments(env("KEYCARD_CLIENT_ID", "cid"))) {
            assertThat(discover(environment))
                    .isInstanceOfSatisfying(
                            WebIdentity.class,
                            identity -> assertThat(identity.clientId()).isEqualTo("cid"));
        }
    }

    @Test
    @DisplayName("inferred and explicitly selected WebIdentity credentials accept an unset or empty client id")
    void inferredAndExplicitlySelectedWebIdentityCredentialsAcceptAnUnsetOrEmptyClientId() {
        for (Map<String, String> clientEnv : List.of(env(), env("KEYCARD_CLIENT_ID", ""))) {
            for (Map<String, String> environment : webIdentityEnvironments(clientEnv)) {
                assertThat(discover(environment))
                        .isInstanceOfSatisfying(
                                WebIdentity.class,
                                identity -> assertThat(identity.clientId()).isNull());
            }
        }
    }

    @Test
    @DisplayName("empty strings count as unset")
    void emptyIsUnset() {
        assertReason(env("KEYCARD_CLIENT_ID", "", "KEYCARD_CLIENT_SECRET", ""), Reason.ABSENT);
    }

    private List<Map<String, String>> webIdentityEnvironments(Map<String, String> base) {
        Map<String, String> inferred = new HashMap<>(base);
        inferred.put("KEYCARD_WEB_IDENTITY_KEY_STORAGE_DIR", dir.toString());
        return List.of(inferred, with(base, "web_identity"));
    }

    private static Credential discover(Map<String, String> environment) {
        return CredentialDiscovery.discover(environment);
    }

    private static CredentialDiscoveryException assertReason(Map<String, String> environment, Reason reason) {
        try {
            discover(environment);
        } catch (CredentialDiscoveryException e) {
            assertThat(e.reason()).isEqualTo(reason);
            return e;
        }
        throw new AssertionError("expected a discovery error with reason " + reason);
    }

    private Path tokenFile(String name) throws Exception {
        Path file = dir.resolve(name + ".jwt");
        Files.writeString(file, "header.payload.signature");
        return file;
    }

    private static Map<String, String> env(String... keysAndValues) {
        Map<String, String> env = new HashMap<>();
        for (int i = 0; i < keysAndValues.length; i += 2) {
            env.put(keysAndValues[i], keysAndValues[i + 1]);
        }
        return env;
    }

    private static Map<String, String> with(Map<String, String> base, String selector) {
        Map<String, String> env = new HashMap<>(base);
        env.put("KEYCARD_APPLICATION_CREDENTIAL_TYPE", selector);
        return env;
    }
}
