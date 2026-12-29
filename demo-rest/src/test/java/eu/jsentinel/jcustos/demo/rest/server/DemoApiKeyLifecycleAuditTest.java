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
import eu.jsentinel.jcustos.audit.ApiKeyIssued;
import eu.jsentinel.jcustos.authentication.ApiKeyRecord;
import eu.jsentinel.jcustos.authentication.InMemoryApiKeyStore;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.demo.rest.cli.CliOperationClient;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.demo.rest.shared.DemoJson;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static com.svenruppert.dependencies.core.net.HttpStatus.CREATED;
import static com.svenruppert.dependencies.core.net.HttpStatus.FORBIDDEN;
import static com.svenruppert.dependencies.core.net.HttpStatus.METHOD_NOT_ALLOWED;
import static com.svenruppert.dependencies.core.net.HttpStatus.NO_CONTENT;
import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL073 (CWE-778, CWE-1053): the issue and every revocation of an API key are audited as
 * {@code ApiKeyIssued} / {@code ApiKeyRevoked}, and {@code GET /api/admin/api-keys} lists the
 * keys. A real {@link DemoRestServer} on loopback (port 0), the real
 * {@code InMemoryApiKeyStore} and audit service; the events are read through
 * {@code GET /api/audit}. A listing that runs between the registration of a key in the index
 * and its save keeps the entry (SB32). No mocks.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@DisplayName("SL073 - API-key issue and revocation are audited, the keys are listed")
class DemoApiKeyLifecycleAuditTest {

  private static final String PASSWORD = "synthetic-Passw0rd-SL073";

  private DemoRestServer server;
  private CliOperationClient client;
  private HttpClient http;
  private String baseUrl;

  @BeforeAll
  void start() throws IOException {
    server = DemoRestServer.start(0, BootstrapConfiguration.disabled(), true);
    baseUrl = "http://localhost:" + server.port();
    client = new CliOperationClient(baseUrl);
    http = HttpClient.newHttpClient();
  }

  @AfterAll
  void stop() {
    server.stop();
  }

  @Test
  @DisplayName("an issued key is one ApiKeyIssued with issuer, subject, scopes, expiry, prefix")
  void issueIsAudited() throws Exception {
    String admin = login("admin", "admin");
    Map<String, Object> created = mintKey(admin, "issue-" + UUID.randomUUID(), "viewer");
    String keyHash = (String) created.get("keyHash");
    String plainKey = (String) created.get("plainKey");

    HttpResponse<String> audit = audit(admin, "ApiKeyIssued", "viewer");
    assertEquals(OK.code(), audit.statusCode());
    List<Map<?, ?>> events = eventsFor(audit.body(), keyHash);
    assertEquals(1, events.size(), audit.body());
    Map<?, ?> event = events.get(0);
    assertEquals("viewer", event.get("subjectId"));
    assertEquals("admin", event.get("issuedBy"));
    assertEquals("document:read", event.get("scopes"));
    assertEquals(created.get("expiresAt"), event.get("expiresAt"));
    assertEquals(created.get("name"), event.get("keyName"));
    assertFalse(audit.body().contains(plainKey), "never the plain key");
    assertFalse(audit.body().contains(keyHash), "never the full hash");
  }

  @Test
  @DisplayName("GET /api/admin/api-keys lists the key without its plain value; 403 without admin:roles")
  void inventory() throws Exception {
    String admin = login("admin", "admin");
    String name = "list-" + UUID.randomUUID();
    Map<String, Object> created = mintKey(admin, name, "editor");
    String keyHash = (String) created.get("keyHash");

    HttpResponse<String> list = send("GET", DemoEndpoints.ADMIN_API_KEYS, admin, null);
    assertEquals(OK.code(), list.statusCode());
    assertFalse(list.body().contains("plainKey"), list.body());
    assertFalse(list.body().contains((String) created.get("plainKey")), list.body());
    Map<?, ?> entry = listed(list.body(), keyHash);
    assertEquals(name, entry.get("name"));
    assertEquals("editor", entry.get("subjectId"));
    assertEquals(List.of("document:read"), entry.get("scopes"));
    assertEquals(created.get("expiresAt"), entry.get("expiresAt"));
    assertEquals(created.get("createdAt"), entry.get("createdAt"));
    assertEquals("admin", entry.get("issuedBy"));
    assertEquals(Boolean.FALSE, entry.get("revoked"));
    assertNull(entry.get("lastUsedAt"));

    String editor = login("editor", "editor");
    assertEquals(FORBIDDEN.code(),
        send("GET", DemoEndpoints.ADMIN_API_KEYS, editor, null).statusCode());
    assertEquals(METHOD_NOT_ALLOWED.code(),
        send("DELETE", DemoEndpoints.ADMIN_API_KEYS, admin, null).statusCode());
  }

  @Test
  @DisplayName("a manual revocation is one ApiKeyRevoked MANUAL; a second call adds none")
  void manualRevocation() throws Exception {
    String admin = login("admin", "admin");
    Map<String, Object> created = mintKey(admin, "revoke-" + UUID.randomUUID(), "viewer");
    String keyHash = (String) listed(
        send("GET", DemoEndpoints.ADMIN_API_KEYS, admin, null).body(),
        (String) created.get("keyHash")).get("keyHash");

    String body = "{\"keyHash\":\"" + keyHash + "\"}";
    assertEquals(OK.code(), send("POST", DemoEndpoints.ADMIN_API_KEYS_REVOKE, admin, body)
        .statusCode());
    List<Map<?, ?>> revoked = eventsFor(audit(admin, "ApiKeyRevoked", "viewer").body(), keyHash);
    assertEquals(1, revoked.size());
    assertEquals("MANUAL", revoked.get(0).get("reason"));
    assertEquals("admin", revoked.get(0).get("revokedBy"));

    assertEquals(OK.code(), send("POST", DemoEndpoints.ADMIN_API_KEYS_REVOKE, admin, body)
        .statusCode(), "still idempotent");
    assertEquals(1, eventsFor(audit(admin, "ApiKeyRevoked", "viewer").body(), keyHash).size(),
        "no second event");
    assertEquals(Boolean.TRUE, listed(send("GET", DemoEndpoints.ADMIN_API_KEYS, admin, null)
        .body(), keyHash).get("revoked"));
  }

  @Test
  @DisplayName("deleting the issuing administrator revokes each key with ISSUER_RIGHTS_LOST")
  void issuerDeleted() throws Exception {
    String admin = login("admin", "admin");
    String issuer = "issuer-" + UUID.randomUUID().toString().substring(0, 8);
    assertEquals(CREATED.code(), send("POST", DemoEndpoints.ADMIN_USERS, admin,
        "{\"username\":\"" + issuer + "\",\"password\":\"" + PASSWORD
            + "\",\"role\":\"ROLE_ADMIN\"}").statusCode());
    String issuerToken = login(issuer, PASSWORD);
    String first = (String) mintKey(issuerToken, "k1-" + issuer, "viewer").get("keyHash");
    String second = (String) mintKey(issuerToken, "k2-" + issuer, "editor").get("keyHash");

    assertEquals(NO_CONTENT.code(),
        send("DELETE", DemoEndpoints.ADMIN_USER_BY_NAME + issuer, admin, null).statusCode());

    for (String[] key : List.of(new String[]{first, "viewer"}, new String[]{second, "editor"})) {
      List<Map<?, ?>> revoked = eventsFor(audit(admin, "ApiKeyRevoked", key[1]).body(), key[0]);
      assertEquals(1, revoked.size(), key[1]);
      assertEquals("ISSUER_RIGHTS_LOST", revoked.get(0).get("reason"));
      assertEquals("admin", revoked.get(0).get("revokedBy"));
      Map<?, ?> entry = listed(send("GET", DemoEndpoints.ADMIN_API_KEYS, admin, null).body(),
          key[0]);
      assertEquals(Boolean.TRUE, entry.get("revoked"));
      assertEquals(issuer, entry.get("issuedBy"));
    }
  }

  @Test
  @DisplayName("a listing between register and save keeps the entry: the key is listed and falls with its issuer")
  void listingBetweenRegisterAndSave() throws Exception {
    // review finding on SL073 (SB32 regression): createApiKey registers the index entry before
    // it saves the key; a listing in between used to drop the entry. The two halves of
    // createApiKey are run here by hand around a real listing over HTTP.
    String admin = login("admin", "admin");
    String issuer = "racer-" + UUID.randomUUID().toString().substring(0, 8);
    assertEquals(CREATED.code(), send("POST", DemoEndpoints.ADMIN_USERS, admin,
        "{\"username\":\"" + issuer + "\",\"password\":\"" + PASSWORD
            + "\",\"role\":\"ROLE_ADMIN\"}").statusCode());
    DemoApiKeyIndex index = ((DemoSubjectResolver) server.subjectResolver()).apiKeyIndex()
        .orElseThrow();
    Instant now = Instant.now(Clock.systemUTC());
    String keyHash = index.hash("synthetic-sl073-race-" + UUID.randomUUID());
    JCustosVersion snapshot = server.securityVersionStore().current(
        new JCustosVersionKey(TenantId.DEFAULT, SubjectId.of("viewer")));
    index.register(keyHash, snapshot, Set.of(issuer), issuer, now.plus(Duration.ofDays(1)));

    HttpResponse<String> during = send("GET", DemoEndpoints.ADMIN_API_KEYS, admin, null);
    assertEquals(OK.code(), during.statusCode());
    assertFalse(during.body().contains(keyHash), "not saved yet, so not listed");
    assertEquals(snapshot, index.snapshot(keyHash), "the entry survived the listing");
    assertEquals(Set.of(issuer), index.accountable(keyHash));

    server.apiKeyStore().save(new ApiKeyRecord(keyHash, TenantId.DEFAULT,
        SubjectId.of("viewer"), "race-" + issuer, Set.of(new PermissionName("document:read")),
        now, Optional.of(now.plus(Duration.ofDays(1))), Optional.empty(), Optional.empty()));
    Map<?, ?> listed = listed(send("GET", DemoEndpoints.ADMIN_API_KEYS, admin, null).body(),
        keyHash);
    assertEquals(issuer, listed.get("issuedBy"));
    assertEquals(Boolean.FALSE, listed.get("revoked"));

    assertEquals(NO_CONTENT.code(),
        send("DELETE", DemoEndpoints.ADMIN_USER_BY_NAME + issuer, admin, null).statusCode());
    assertEquals(Boolean.TRUE, listed(send("GET", DemoEndpoints.ADMIN_API_KEYS, admin, null)
        .body(), keyHash).get("revoked"), "the issuer's deletion revoked the key");
    List<Map<?, ?>> revoked = eventsFor(audit(admin, "ApiKeyRevoked", "viewer").body(), keyHash);
    assertEquals(1, revoked.size());
    assertEquals("ISSUER_RIGHTS_LOST", revoked.get(0).get("reason"));
  }

  @Test
  @DisplayName("the index drops an entry only once its recorded expiry has passed")
  void indexPurgesByExpiryOnly() {
    InMemoryApiKeyStore store = new InMemoryApiKeyStore();
    DemoApiKeyIndex index = new DemoApiKeyIndex(store, new Sha256TokenHasher());
    Instant now = Instant.parse("2026-12-27T10:00:00Z");
    String pending = index.hash("synthetic-pending");
    String expired = index.hash("synthetic-expired");
    String unbounded = index.hash("synthetic-unbounded");
    JCustosVersion snapshot = JCustosVersion.INITIAL;
    index.register(pending, snapshot, Set.of("admin"), "admin", now.plusSeconds(60));
    index.register(expired, snapshot, Set.of("admin"), "admin", now);
    index.register(unbounded, snapshot, Set.of("admin"), "admin", null);

    assertTrue(index.inventory().isEmpty(), "nothing saved, nothing listed");
    assertEquals(Set.of("admin"), index.accountable(pending), "listing drops nothing");
    assertEquals(Set.of("admin"), index.accountable(expired), "listing drops nothing");

    assertEquals(1, index.purgeExpired(now), "expiry at now counts as expired");
    assertEquals(Set.of(), index.accountable(expired));
    assertEquals(Set.of("admin"), index.accountable(pending));
    assertEquals(Set.of("admin"), index.accountable(unbounded));
    assertEquals(1, index.purgeExpired(now.plusSeconds(60)));
    assertEquals(Set.of("admin"), index.accountable(unbounded), "no expiry, never purged");
  }

  // ── helpers ────────────────────────────────────────────────────

  private static List<Map<?, ?>> eventsFor(String auditBody, String keyHash) {
    String prefix = ApiKeyIssued.hashPrefixOf(keyHash);
    Object events = DemoJson.decodeObject(auditBody).get("events");
    assertTrue(events instanceof List<?>, auditBody);
    return ((List<?>) events).stream()
        .<Map<?, ?>>map(e -> (Map<?, ?>) e)
        .filter(e -> prefix.equals(e.get("keyHashPrefix")))
        .toList();
  }

  private static Map<?, ?> listed(String listBody, String keyHash) {
    Object keys = DemoJson.decodeObject(listBody).get("apiKeys");
    assertTrue(keys instanceof List<?>, listBody);
    return ((List<?>) keys).stream()
        .map(e -> (Map<?, ?>) e)
        .filter(e -> keyHash.equals(e.get("keyHash")))
        .findFirst()
        .orElseThrow(() -> new AssertionError("key not listed: " + listBody));
  }

  private HttpResponse<String> audit(String token, String type, String subject)
      throws IOException, InterruptedException {
    return send("GET", DemoEndpoints.AUDIT + "?type=" + type + "&subject="
        + URLEncoder.encode(subject, StandardCharsets.UTF_8), token, null);
  }

  private Map<String, Object> mintKey(String token, String name, String subjectId)
      throws IOException, InterruptedException {
    HttpResponse<String> response = send("POST", DemoEndpoints.ADMIN_API_KEYS, token,
        "{\"name\":\"" + name + "\",\"subjectId\":\"" + subjectId
            + "\",\"scopes\":[\"document:read\"]}");
    assertEquals(CREATED.code(), response.statusCode(), response.body());
    Map<String, Object> created = DemoJson.decodeObject(response.body());
    assertNotNull(created.get("keyHash"));
    return created;
  }

  private HttpResponse<String> send(String method, String path, String token, String body)
      throws IOException, InterruptedException {
    HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path))
        .header("Authorization", "Bearer " + token);
    if (body != null) {
      builder.header("Content-Type", MediaType.APPLICATION_JSON.mime());
    }
    builder.method(method, body == null
        ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
    return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
  }

  private String login(String username, String password)
      throws IOException, InterruptedException {
    HttpResponse<String> response = client.login(username, password);
    assertEquals(OK.code(), response.statusCode(), response.body());
    return String.valueOf(DemoJson.decodeObject(response.body()).get("token"));
  }
}
