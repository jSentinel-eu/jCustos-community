/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 */
package eu.jsentinel.jcustos.demo.rest.server;

import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.accountlifecycle.JCustosNotification;
import eu.jsentinel.jcustos.audit.ApiKeyDenied;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.UserCreated;
import eu.jsentinel.jcustos.authentication.ApiKeyAuthenticationService;
import eu.jsentinel.jcustos.authentication.ApiKeyRecord;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.CredentialUpdateResult;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.demo.rest.shared.DemoJson;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.rest.RestHeaders;
import eu.jsentinel.jcustos.rest.RestJCustosVersionFilter;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static com.svenruppert.dependencies.core.net.HttpStatus.BAD_REQUEST;
import static com.svenruppert.dependencies.core.net.HttpStatus.CREATED;
import static com.svenruppert.dependencies.core.net.HttpStatus.FORBIDDEN;
import static com.svenruppert.dependencies.core.net.HttpStatus.NOT_FOUND;
import static com.svenruppert.dependencies.core.net.HttpStatus.NO_CONTENT;
import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB32 (CWE-613, CWE-269), end to end over HTTP: deleting or demoting an account ends its
 * API keys and the keys it minted, not only its bearer tokens.
 * <p>
 * Real {@link DemoRestServer} on the loopback interface (port 0), started with the
 * first-administrator bootstrap and without the insecure seed accounts; real
 * {@code InMemoryApiKeyStore}, {@code InMemoryJCustosVersionStore} and refresh-token store
 * behind it; requests through {@link HttpClient}. No mocks.
 */
@DisplayName("SB32 — demo-rest ends API keys together with the account's rights")
class DemoApiKeyRevocationTest {

  private static final String ADMIN = "root";
  private static final String ADMIN_PASSWORD = "Root-Pass-7x9q-Lw3";
  private static final String PASSWORD = "Acct-Pass-4k8m-Zt6";

  private DemoRestServer server;
  private String baseUrl;
  private final HttpClient http = HttpClient.newHttpClient();
  private String adminToken;

  @BeforeEach
  void start(@TempDir Path tmp) throws Exception {
    Path tokenFile = tmp.resolve("bootstrap.token");
    server = DemoRestServer.start(0, BootstrapConfiguration.persistent(tokenFile), false);
    baseUrl = "http://127.0.0.1:" + server.port();
    HttpResponse<String> bootstrap = post(DemoEndpoints.BOOTSTRAP_ADMIN, null, null, Map.of(
        "bootstrapToken", readBootstrapToken(tokenFile),
        "username", ADMIN,
        "password", ADMIN_PASSWORD));
    assertEquals(CREATED.code(), bootstrap.statusCode(), bootstrap.body());
    adminToken = login(ADMIN, ADMIN_PASSWORD);
  }

  @AfterEach
  void stop() {
    server.stop();
  }

  @Test
  @DisplayName("issuing administrator deleted: its keys - and keys minted with them - are 401")
  void deletedIssuerLosesItsKeys() throws Exception {
    createUser("mallory", "ROLE_ADMIN");
    createUser("svc", "ROLE_ADMIN");
    String malloryToken = login("mallory", PASSWORD);
    Map<String, Object> malloryKey = mintKey(malloryToken, null, "svc",
        List.of("admin:access", "admin:roles", "audit:read"));
    String plainKey = (String) malloryKey.get("plainKey");
    // a key minted with mallory's key is mallory's responsibility as well
    String chainedKey = (String) mintKey(null, plainKey, "svc", List.of("admin:access"))
        .get("plainKey");
    String unrelatedKey = (String) mintKey(adminToken, null, "svc", List.of("admin:access"))
        .get("plainKey");
    assertEquals(OK.code(), get(DemoEndpoints.ADMIN_USERS, null, plainKey).statusCode());

    assertEquals(NO_CONTENT.code(), delete(DemoEndpoints.ADMIN_USER_BY_NAME + "mallory"));

    assertEquals(UNAUTHORIZED.code(), get(DemoEndpoints.ADMIN_USERS, null, plainKey).statusCode(),
        "the key mallory minted ends with mallory");
    HttpResponse<String> backdoor = post(DemoEndpoints.ADMIN_USERS, null, plainKey, Map.of(
        "username", "backdoor", "password", PASSWORD, "role", "ROLE_ADMIN"));
    assertEquals(UNAUTHORIZED.code(), backdoor.statusCode());
    assertFalse(auditEvents(UserCreated.class).stream()
            .map(UserCreated.class::cast)
            .anyMatch(e -> "backdoor".equals(e.username())),
        "no account was created with the dead key");
    String keyHash = (String) malloryKey.get("keyHash");
    assertTrue(auditEvents(ApiKeyDenied.class).stream()
            .map(ApiKeyDenied.class::cast)
            .anyMatch(e -> keyHash.equals(e.keyHash())),
        "the refusal of the key is audited");
    assertEquals(UNAUTHORIZED.code(), get(DemoEndpoints.ADMIN_STATUS, null, chainedKey).statusCode(),
        "a key minted with mallory's key ends with mallory as well");
    assertEquals(OK.code(), get(DemoEndpoints.ADMIN_STATUS, null, unrelatedKey).statusCode(),
        "keys other administrators minted are not affected");
  }

  @Test
  @DisplayName("issuing administrator marked compromised: the keys it issued are revoked")
  void compromisedIssuerLosesIssuedKeys() throws Exception {
    createUser("mallory", "ROLE_ADMIN");
    createUser("svc", "ROLE_ADMIN");
    String malloryToken = login("mallory", PASSWORD);
    Map<String, Object> issued = mintKey(malloryToken, null, "svc",
        List.of("admin:access", "admin:roles"));
    String issuedKey = (String) issued.get("plainKey");
    String ownKey = (String) mintKey(malloryToken, null, "mallory", List.of("admin:access"))
        .get("plainKey");
    String unrelatedKey = (String) mintKey(adminToken, null, "svc", List.of("admin:access"))
        .get("plainKey");
    assertEquals(OK.code(), get(DemoEndpoints.ADMIN_STATUS, null, issuedKey).statusCode());

    // the response to a stolen administrator session (SB32 scenario 1)
    assertInstanceOf(CredentialUpdateResult.Updated.class, server.accountLifecycle()
        .transition("mallory", CredentialStatus.ACTIVE, CredentialStatus.COMPROMISED,
            "session stolen"));

    assertEquals(UNAUTHORIZED.code(), get(DemoEndpoints.ADMIN_STATUS, null, issuedKey).statusCode(),
        "a key issued by the compromised administrator for another subject ends");
    assertTrue(server.apiKeyStore().findByHash((String) issued.get("keyHash"))
        .map(ApiKeyRecord::isRevoked).orElse(false), "and is revoked in the store");
    assertEquals(UNAUTHORIZED.code(), get(DemoEndpoints.ADMIN_STATUS, null, ownKey).statusCode(),
        "the compromised account's own key ends as well");
    assertEquals(OK.code(), get(DemoEndpoints.ADMIN_STATUS, null, unrelatedKey).statusCode(),
        "keys other administrators issued are not affected");
  }

  @Test
  @DisplayName("subject deleted: its keys are 401 and revoked in the store")
  void deletedSubjectLosesItsKeys() throws Exception {
    createUser("svc", "ROLE_ADMIN");
    createUser("other", "ROLE_ADMIN");
    String plainKey = (String) mintKey(adminToken, null, "svc",
        List.of("audit:read", "admin:access")).get("plainKey");
    String otherKey = (String) mintKey(adminToken, null, "other",
        List.of("audit:read", "admin:access")).get("plainKey");
    assertEquals(OK.code(), get(DemoEndpoints.AUDIT, null, plainKey).statusCode());

    assertEquals(NO_CONTENT.code(), delete(DemoEndpoints.ADMIN_USER_BY_NAME + "svc"));

    assertEquals(UNAUTHORIZED.code(), get(DemoEndpoints.AUDIT, null, plainKey).statusCode());
    assertEquals(UNAUTHORIZED.code(), get(DemoEndpoints.ADMIN_STATUS, null, plainKey).statusCode());
    List<ApiKeyRecord> records = server.apiKeyStore()
        .listBySubject(TenantId.DEFAULT, SubjectId.of("svc"));
    assertFalse(records.isEmpty());
    assertTrue(records.stream().allMatch(ApiKeyRecord::isRevoked),
        "every key of the deleted subject is revoked");
    assertEquals(OK.code(), get(DemoEndpoints.AUDIT, null, otherKey).statusCode(),
        "keys of other accounts are not affected");
  }

  @Test
  @DisplayName("issuer demoted: the keys it minted and its own keys stop working")
  void demotedIssuerLosesItsKeys() throws Exception {
    createUser("mallory", "ROLE_ADMIN");
    createUser("svc", "ROLE_ADMIN");
    String malloryToken = login("mallory", PASSWORD);
    String issuedKey = (String) mintKey(malloryToken, null, "svc",
        List.of("admin:access", "admin:roles")).get("plainKey");
    String ownKey = (String) mintKey(malloryToken, null, "mallory",
        List.of("admin:access", "document:read")).get("plainKey");
    String unrelatedKey = (String) mintKey(adminToken, null, "svc", List.of("admin:access"))
        .get("plainKey");

    HttpResponse<String> demote = put(DemoEndpoints.ADMIN_USER_BY_NAME + "mallory",
        Map.of("role", "ROLE_VIEWER"));
    assertEquals(OK.code(), demote.statusCode());

    assertEquals(UNAUTHORIZED.code(), get(DemoEndpoints.ADMIN_USERS, null, issuedKey).statusCode(),
        "a key minted by a demoted administrator ends");
    int ownKeyStatus = get(DemoEndpoints.ADMIN_STATUS, null, ownKey).statusCode();
    assertTrue(ownKeyStatus == UNAUTHORIZED.code() || ownKeyStatus == FORBIDDEN.code(),
        "the demoted account's own key keeps no administrative scope: " + ownKeyStatus);
    assertEquals(OK.code(), get(DemoEndpoints.ADMIN_STATUS, null, unrelatedKey).statusCode());
  }

  @Test
  @DisplayName("version bump of the subject: the next request with the key is 401 SessionStale")
  void versionBumpMakesTheKeyStale() throws Exception {
    createUser("svc", "ROLE_ADMIN");
    String plainKey = (String) mintKey(adminToken, null, "svc", List.of("admin:access"))
        .get("plainKey");
    assertEquals(OK.code(), get(DemoEndpoints.ADMIN_STATUS, null, plainKey).statusCode());

    server.securityVersionStore().increment(
        new JCustosVersionKey(TenantId.DEFAULT, SubjectId.of("svc")));

    HttpResponse<String> stale = get(DemoEndpoints.ADMIN_STATUS, null, plainKey);
    assertEquals(UNAUTHORIZED.code(), stale.statusCode());
    assertEquals(RestJCustosVersionFilter.SESSION_STALE_CHALLENGE,
        stale.headers().firstValue(RestHeaders.WWW_AUTHENTICATE).orElse(null));
  }

  @Test
  @DisplayName("name reused: the old key stays 401, the new account owns no old documents")
  void reusedNameInheritsNothing() throws Exception {
    // The seeded owned document 1 belongs to the user name "editor".
    createUser("editor", "ROLE_EDITOR");
    String editorToken = login("editor", PASSWORD);
    assertEquals(OK.code(),
        get(DemoEndpoints.OWNED_DOCUMENT_BY_ID + "1", editorToken, null).statusCode());
    String oldKey = (String) mintKey(adminToken, null, "editor", List.of("document:read"))
        .get("plainKey");
    assertEquals(OK.code(), get(DemoEndpoints.DOCUMENTS, null, oldKey).statusCode());

    assertEquals(NO_CONTENT.code(), delete(DemoEndpoints.ADMIN_USER_BY_NAME + "editor"));
    createUser("editor", "ROLE_EDITOR");
    String newToken = login("editor", PASSWORD);

    assertEquals(UNAUTHORIZED.code(), get(DemoEndpoints.DOCUMENTS, null, oldKey).statusCode(),
        "the old key does not come back with the name");
    assertNotEquals(OK.code(),
        get(DemoEndpoints.OWNED_DOCUMENT_BY_ID + "1", newToken, null).statusCode(),
        "the new account does not own the deleted account's document");
  }

  @Test
  @DisplayName("refresh token and reset link of a deleted account are refused")
  void refreshAndResetTokensEndWithTheAccount() throws Exception {
    createUser("svc", "ROLE_EDITOR");
    HttpResponse<String> issued = post(DemoEndpoints.AUTH_TOKEN_ISSUE, login("svc", PASSWORD),
        null, Map.of("subjectId", "svc"));
    assertEquals(OK.code(), issued.statusCode());
    String refreshToken = (String) DemoJson.decodeObject(issued.body()).get("refreshToken");
    HttpResponse<String> reset = post(DemoEndpoints.PASSWORD_RESET_REQUEST, null, null,
        Map.of("subjectId", "svc"));
    assertEquals(OK.code(), reset.statusCode());
    // SB73, NB03: the link reaches the account's notification channel, not the caller
    List<String> resetTokens = server.notificationOutbox()
        .plainTokens(JCustosNotification.Kind.PASSWORD_RESET_REQUESTED, "svc");
    assertEquals(1, resetTokens.size(), "a reset link was issued");
    String resetToken = resetTokens.getFirst();

    assertEquals(NO_CONTENT.code(), delete(DemoEndpoints.ADMIN_USER_BY_NAME + "svc"));

    assertEquals(UNAUTHORIZED.code(), post(DemoEndpoints.AUTH_TOKEN_REFRESH, null, null,
        Map.of("refreshToken", refreshToken)).statusCode());
    assertEquals(NOT_FOUND.code(), post(DemoEndpoints.PASSWORD_RESET_CONSUME, null, null,
        Map.of("token", resetToken)).statusCode(), "the reset link was revoked");
  }

  @Test
  @DisplayName("a key never grants more than its account's role, and needs an account")
  void keyScopesAreBoundToTheAccount() throws Exception {
    createUser("viewer", "ROLE_VIEWER");
    String viewerKey = (String) mintKey(adminToken, null, "viewer",
        List.of("admin:access", "admin:roles", "document:read")).get("plainKey");
    assertEquals(OK.code(), get(DemoEndpoints.DOCUMENTS, null, viewerKey).statusCode());
    assertEquals(FORBIDDEN.code(), get(DemoEndpoints.ADMIN_USERS, null, viewerKey).statusCode(),
        "admin scopes on a viewer's key grant nothing");

    HttpResponse<String> unknownSubject = post(DemoEndpoints.ADMIN_API_KEYS, adminToken, null,
        Map.of("name", "ghost-key", "subjectId", "ghost", "scopes", List.of("document:read")));
    assertEquals(BAD_REQUEST.code(), unknownSubject.statusCode(),
        "a key needs an existing account");

    // A key in the store whose account is gone - written past the handler - is refused.
    // Since SC007 the sign-in gate of the API-key service refuses it first (ApiKeyDenied /
    // AccountInactive); the resolver's own check (SubjectRemoved) stays as a second line.
    String plainKey = HexFormat.of().formatHex(UUID.randomUUID().toString().getBytes());
    String keyHash = new Sha256TokenHasher().hash(plainKey.toCharArray());
    server.apiKeyStore().save(new ApiKeyRecord(keyHash, TenantId.DEFAULT,
        SubjectId.of("ghost"), "orphan", Set.of(new PermissionName("document:read")),
        Instant.now(), Optional.empty(), Optional.empty(), Optional.empty()));
    assertEquals(UNAUTHORIZED.code(), get(DemoEndpoints.DOCUMENTS, null, plainKey).statusCode());
    assertTrue(auditEvents(ApiKeyDenied.class).stream()
        .map(ApiKeyDenied.class::cast)
        .anyMatch(e -> keyHash.equals(e.keyHash())
            && ApiKeyAuthenticationService.REASON_ACCOUNT_INACTIVE.equals(e.reason())));
  }

  @Test
  @DisplayName("a key expires after 90 days at the latest; a later expiresAt is refused")
  void keysExpire() throws Exception {
    createUser("svc", "ROLE_ADMIN");
    Instant before = Instant.now();
    Map<String, Object> key = mintKey(adminToken, null, "svc", List.of("admin:access"));
    Instant expiresAt = Instant.parse((String) key.get("expiresAt"));
    assertFalse(expiresAt.isAfter(Instant.now().plus(DemoHandlers.API_KEY_MAX_LIFETIME)));
    assertTrue(expiresAt.isAfter(before.plus(DemoHandlers.API_KEY_MAX_LIFETIME)
        .minus(1, ChronoUnit.MINUTES)));

    Map<String, Object> tooLong = new LinkedHashMap<>();
    tooLong.put("name", "long");
    tooLong.put("subjectId", "svc");
    tooLong.put("scopes", List.of("admin:access"));
    tooLong.put("expiresAt", Instant.now().plus(365, ChronoUnit.DAYS).toString());
    assertEquals(BAD_REQUEST.code(),
        post(DemoEndpoints.ADMIN_API_KEYS, adminToken, null, tooLong).statusCode());

    tooLong.put("expiresAt", Instant.now().minus(1, ChronoUnit.MINUTES).toString());
    assertEquals(BAD_REQUEST.code(),
        post(DemoEndpoints.ADMIN_API_KEYS, adminToken, null, tooLong).statusCode(),
        "an expiry in the past is refused");
    tooLong.put("expiresAt", "next tuesday");
    assertEquals(BAD_REQUEST.code(),
        post(DemoEndpoints.ADMIN_API_KEYS, adminToken, null, tooLong).statusCode(),
        "an expiry that is no ISO-8601 instant is refused");

    Instant shorter = Instant.now().plus(7, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS);
    tooLong.put("expiresAt", shorter.toString());
    HttpResponse<String> shortKey = post(DemoEndpoints.ADMIN_API_KEYS, adminToken, null, tooLong);
    assertEquals(CREATED.code(), shortKey.statusCode(), shortKey.body());
    assertEquals(shorter.toString(), DemoJson.decodeObject(shortKey.body()).get("expiresAt"),
        "a shorter expiry is kept as requested");
  }

  // ── helpers ────────────────────────────────────────────────────

  private void createUser(String username, String role) throws Exception {
    HttpResponse<String> created = post(DemoEndpoints.ADMIN_USERS, adminToken, null, Map.of(
        "username", username, "password", PASSWORD, "role", role));
    assertEquals(CREATED.code(), created.statusCode(), created.body());
  }

  private Map<String, Object> mintKey(String bearer, String apiKey, String subjectId,
                                      List<String> scopes) throws Exception {
    HttpResponse<String> minted = post(DemoEndpoints.ADMIN_API_KEYS, bearer, apiKey, Map.of(
        "name", "key-" + subjectId, "subjectId", subjectId, "scopes", scopes));
    assertEquals(CREATED.code(), minted.statusCode(), minted.body());
    return DemoJson.decodeObject(minted.body());
  }

  private String login(String username, String password) throws Exception {
    HttpResponse<String> login = post(DemoEndpoints.LOGIN, null, null,
        Map.of("username", username, "password", password));
    assertEquals(OK.code(), login.statusCode(), login.body());
    return String.valueOf(DemoJson.decodeObject(login.body()).get("token"));
  }

  private int delete(String path) throws Exception {
    return send("DELETE", path, adminToken, null, null).statusCode();
  }

  private HttpResponse<String> put(String path, Map<String, Object> body) throws Exception {
    return send("PUT", path, adminToken, null, DemoJson.encode(body));
  }

  private HttpResponse<String> get(String path, String bearer, String apiKey) throws Exception {
    return send("GET", path, bearer, apiKey, null);
  }

  private HttpResponse<String> post(String path, String bearer, String apiKey,
                                    Map<String, ?> body) throws Exception {
    return send("POST", path, bearer, apiKey, DemoJson.encode(body));
  }

  private HttpResponse<String> send(String method, String path, String bearer, String apiKey,
                                    String body) throws IOException, InterruptedException {
    HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path));
    if (bearer != null) {
      builder.header("Authorization", "Bearer " + bearer);
    }
    if (apiKey != null) {
      builder.header(DemoSubjectResolver.API_KEY_HEADER, apiKey);
    }
    if (body != null) {
      builder.header("Content-Type", MediaType.APPLICATION_JSON.mime());
    }
    builder.method(method, body == null
        ? HttpRequest.BodyPublishers.noBody()
        : HttpRequest.BodyPublishers.ofString(body));
    return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
  }

  private static List<AuditEvent> auditEvents(Class<? extends AuditEvent> type) {
    return JCustosServiceResolver.securityAuditService().query(AuditQuery.ofType(type));
  }

  private static String readBootstrapToken(Path tokenFile) throws IOException {
    for (String line : Files.readAllLines(tokenFile)) {
      if (line.startsWith("token=")) {
        return line.substring("token=".length()).trim();
      }
    }
    throw new AssertionError("token line missing in " + tokenFile);
  }
}
