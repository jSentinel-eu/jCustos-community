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
package eu.jsentinel.jcustos.authentication;

import eu.jsentinel.jcustos.audit.ApiKeyDenied;
import eu.jsentinel.jcustos.audit.ApiKeyUsed;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.AuditSinkFailureProbe;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.TokenHasher;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("ApiKeyAuthenticationService")
class ApiKeyAuthenticationServiceTest {

  private static final SubjectId ALICE = new SubjectId("alice");
  private static final Instant T0 = Instant.parse("2026-01-01T00:00:00Z");
  private static final PermissionName READ = new PermissionName("document:read");

  private static final class FakeHasher implements TokenHasher {
    @Override public String hash(char[] raw) {
      return "h:" + HexFormat.of().formatHex(new String(raw).getBytes());
    }
  }

  /** Deterministic construction, salted output — the dangerous shape the guard rejects. */
  private static final class SaltedTokenHasher implements TokenHasher {
    private final java.security.SecureRandom rng = new java.security.SecureRandom();
    @Override public String hash(char[] raw) {
      byte[] salt = new byte[8];
      rng.nextBytes(salt);
      return HexFormat.of().formatHex(salt) + ":" + new String(raw);
    }
  }

  @Test
  @DisplayName("the deprecated ctor rejects a salted PasswordHasher at construction (H2)")
  void saltedPasswordHasherRejected() {
    PasswordHasher salted = new Pbkdf2PasswordHasher(); // real, salted per call — no mock
    assertThrows(IllegalArgumentException.class,
        () -> new ApiKeyAuthenticationService(new InMemoryApiKeyStore(), salted,
            new CollectingAuditService()));
  }

  @Test
  @DisplayName("a non-deterministic TokenHasher makes authenticate() silently fail — why the guard exists (H2)")
  void nonDeterministicHasherBreaksAuth() {
    InMemoryApiKeyStore store = new InMemoryApiKeyStore();
    SaltedTokenHasher salted = new SaltedTokenHasher();
    seed(store, salted, "plain-k1", "my-key");
    ApiKeyAuthenticationService service = new ApiKeyAuthenticationService(
        store, salted, new CollectingAuditService());
    assertTrue(service.authenticate("plain-k1").isEmpty(),
        "a salted hasher stores under one hash and looks up under another");
  }

  private static Clock fixed(Instant at) { return Clock.fixed(at, ZoneOffset.UTC); }

  private ApiKeyRecord seed(InMemoryApiKeyStore store, TokenHasher hasher,
                            String plain, String name) {
    ApiKeyRecord record = new ApiKeyRecord(
        hasher.hash(plain.toCharArray()), TenantId.DEFAULT, ALICE,
        name, Set.of(READ), T0,
        Optional.of(T0.plusSeconds(3600)),
        Optional.empty(), Optional.empty());
    store.save(record);
    return record;
  }

  @Test
  @DisplayName("authenticate on a live key returns the record and emits ApiKeyUsed")
  void authenticateLiveKey() {
    InMemoryApiKeyStore store = new InMemoryApiKeyStore();
    FakeHasher hasher = new FakeHasher();
    CollectingAuditService audit = new CollectingAuditService();
    ApiKeyRecord record = seed(store, hasher, "plain-k1", "my-key");

    ApiKeyAuthenticationService service = new ApiKeyAuthenticationService(
        store, hasher, audit, TenantId.DEFAULT, fixed(T0.plusSeconds(60)));

    Optional<ApiKeyRecord> authed = service.authenticate("plain-k1");
    assertTrue(authed.isPresent());
    assertEquals(record.keyHash(), authed.get().keyHash());
    assertEquals(Optional.of(T0.plusSeconds(60)), authed.get().lastUsedAt());

    // store updated
    assertEquals(Optional.of(T0.plusSeconds(60)),
        store.findByHash(record.keyHash()).orElseThrow().lastUsedAt());

    // audit: a single ApiKeyUsed
    assertEquals(1, audit.published.size());
    ApiKeyUsed used = (ApiKeyUsed) audit.published.get(0);
    assertEquals("alice", used.subjectId());
    assertEquals("my-key", used.keyName());
    assertEquals(record.keyHash(), used.keyHash());
  }

  @Test
  @DisplayName("unknown key → empty + ApiKeyDenied{reason=Unknown}")
  void unknownKeyDenied() {
    InMemoryApiKeyStore store = new InMemoryApiKeyStore();
    FakeHasher hasher = new FakeHasher();
    CollectingAuditService audit = new CollectingAuditService();
    ApiKeyAuthenticationService service = new ApiKeyAuthenticationService(
        store, hasher, audit, TenantId.DEFAULT, fixed(T0));

    assertTrue(service.authenticate("ghost").isEmpty());

    assertEquals(1, audit.published.size());
    ApiKeyDenied denied = (ApiKeyDenied) audit.published.get(0);
    assertEquals("Unknown", denied.reason());
    assertEquals("", denied.subjectId());
  }

  @Test
  @DisplayName("foreign-tenant key → empty + ApiKeyDenied{reason=ForeignTenant}")
  void foreignTenantDenied() {
    InMemoryApiKeyStore store = new InMemoryApiKeyStore();
    FakeHasher hasher = new FakeHasher();
    ApiKeyRecord record = new ApiKeyRecord(
        hasher.hash("plain".toCharArray()),
        new TenantId("acme"), ALICE, "k", Set.of(), T0,
        Optional.empty(), Optional.empty(), Optional.empty());
    store.save(record);

    CollectingAuditService audit = new CollectingAuditService();
    ApiKeyAuthenticationService defaultSvc = new ApiKeyAuthenticationService(
        store, hasher, audit, TenantId.DEFAULT, fixed(T0));

    assertTrue(defaultSvc.authenticate("plain").isEmpty());
    assertEquals("ForeignTenant", ((ApiKeyDenied) audit.published.get(0)).reason());
  }

  @Test
  @DisplayName("revoked key → empty + ApiKeyDenied{reason=Revoked}")
  void revokedKeyDenied() {
    InMemoryApiKeyStore store = new InMemoryApiKeyStore();
    FakeHasher hasher = new FakeHasher();
    ApiKeyRecord record = seed(store, hasher, "plain", "k")
        .withRevokedAt(T0.plusSeconds(10));
    store.save(record);

    CollectingAuditService audit = new CollectingAuditService();
    ApiKeyAuthenticationService service = new ApiKeyAuthenticationService(
        store, hasher, audit, TenantId.DEFAULT, fixed(T0.plusSeconds(20)));

    assertTrue(service.authenticate("plain").isEmpty());
    assertEquals("Revoked", ((ApiKeyDenied) audit.published.get(0)).reason());
  }

  @Test
  @DisplayName("expired key → empty + ApiKeyDenied{reason=Expired}")
  void expiredKeyDenied() {
    InMemoryApiKeyStore store = new InMemoryApiKeyStore();
    FakeHasher hasher = new FakeHasher();
    seed(store, hasher, "plain", "k"); // expires at T0+3600

    CollectingAuditService audit = new CollectingAuditService();
    ApiKeyAuthenticationService service = new ApiKeyAuthenticationService(
        store, hasher, audit, TenantId.DEFAULT, fixed(T0.plusSeconds(7200)));

    assertTrue(service.authenticate("plain").isEmpty());
    assertEquals("Expired", ((ApiKeyDenied) audit.published.get(0)).reason());
  }

  @Test
  @DisplayName("null / blank input is silently rejected (no audit)")
  void blankInputRejected() {
    InMemoryApiKeyStore store = new InMemoryApiKeyStore();
    CollectingAuditService audit = new CollectingAuditService();
    ApiKeyAuthenticationService service = new ApiKeyAuthenticationService(
        store, new FakeHasher(), audit);
    assertTrue(service.authenticate(null).isEmpty());
    assertTrue(service.authenticate("").isEmpty());
    assertTrue(audit.published.isEmpty(),
        "no audit for malformed input — the request is rejected before reaching the store");
  }

  @Test
  @DisplayName("audit failures do not turn success into denial")
  void auditFailureSwallowed() {
    InMemoryApiKeyStore store = new InMemoryApiKeyStore();
    FakeHasher hasher = new FakeHasher();
    seed(store, hasher, "plain", "k");

    JCustosAuditService throwing = new JCustosAuditService() {
      @Override public void publish(AuditEvent event) { throw new RuntimeException("boom"); }
      @Override public List<AuditEvent> query(AuditQuery query) { return List.of(); }
    };
    ApiKeyAuthenticationService service = new ApiKeyAuthenticationService(
        store, hasher, throwing, TenantId.DEFAULT, fixed(T0.plusSeconds(60)));

    assertTrue(service.authenticate("plain").isPresent());
  }

  @Test
  @DisplayName("null arguments are rejected")
  void rejectNulls() {
    InMemoryApiKeyStore store = new InMemoryApiKeyStore();
    FakeHasher hasher = new FakeHasher();
    CollectingAuditService audit = new CollectingAuditService();

    assertThrows(NullPointerException.class,
        () -> new ApiKeyAuthenticationService(null, hasher, audit));
    assertThrows(NullPointerException.class,
        () -> new ApiKeyAuthenticationService(store, (TokenHasher) null, audit));
    assertThrows(NullPointerException.class,
        () -> new ApiKeyAuthenticationService(store, hasher, null));
    assertThrows(NullPointerException.class,
        () -> new ApiKeyAuthenticationService(store, hasher, audit, TenantId.DEFAULT, null));
  }

  private static final class CollectingAuditService implements JCustosAuditService {
    final List<AuditEvent> published = new ArrayList<>();
    @Override public void publish(AuditEvent event) { published.add(event); }
    @Override public List<AuditEvent> query(AuditQuery query) { return List.copyOf(published); }
  }

  @Test
  @DisplayName("ER33: a failing sink leaves exactly one audit/sink-failure WARN naming ApiKeyUsed")
  void auditFailureIsReported() {
    InMemoryApiKeyStore store = new InMemoryApiKeyStore();
    FakeHasher hasher = new FakeHasher();
    ApiKeyRecord record = seed(store, hasher, "plain-er33", "key-er33");
    ApiKeyAuthenticationService service = new ApiKeyAuthenticationService(
        store, hasher, AuditSinkFailureProbe.throwingSink(), TenantId.DEFAULT,
        fixed(T0.plusSeconds(60)));

    var captured = AuditSinkFailureProbe.captureStdErr(() -> service.authenticate("plain-er33"));

    assertTrue(captured.result().isPresent(), "audit failure must not turn success into denial");
    AuditSinkFailureProbe.assertOneSinkFailure(captured.stderr(), "ApiKeyUsed",
        "ApiKeyAuthenticationService", ALICE.value(), "key-er33", record.keyHash());
  }

  @Test
  @DisplayName("ER33: a failing markUsed keeps the success and leaves one WARN with a hash prefix only")
  void markUsedFailureIsReported() {
    InMemoryApiKeyStore real = new InMemoryApiKeyStore();
    FakeHasher hasher = new FakeHasher();
    ApiKeyRecord record = seed(real, hasher, "plain-er33", "key-er33");
    // JDK dynamic proxy over the real store: only markUsed fails
    ApiKeyStore store = (ApiKeyStore) Proxy.newProxyInstance(
        ApiKeyStore.class.getClassLoader(), new Class<?>[]{ApiKeyStore.class},
        (proxy, method, args) -> {
          if (method.getName().equals("markUsed")) {
            // a store that echoes the hash in its message
            throw new IllegalStateException("store offline for " + args[0]);
          }
          try {
            return method.invoke(real, args);
          } catch (InvocationTargetException e) {
            throw e.getCause();
          }
        });
    CollectingAuditService audit = new CollectingAuditService();
    ApiKeyAuthenticationService service = new ApiKeyAuthenticationService(
        store, hasher, audit, TenantId.DEFAULT, fixed(T0.plusSeconds(60)));

    var captured = AuditSinkFailureProbe.captureStdErr(() -> service.authenticate("plain-er33"));

    assertTrue(captured.result().isPresent(), "a markUsed failure must not deny the key");
    assertEquals(1, audit.published.size(), "ApiKeyUsed is still audited");
    var lines = AuditSinkFailureProbe.linesWith(captured.stderr(),
        ApiKeyAuthenticationService.MARK_USED_FAILED_CODE);
    assertEquals(1, lines.size(), captured.stderr());
    String line = lines.getFirst();
    assertTrue(line.contains("WARN"), line);
    assertTrue(line.contains(record.keyHash().substring(0,
        ApiKeyAuthenticationService.HASH_PREFIX_LENGTH) + "..."), line);
    assertTrue(line.endsWith(IllegalStateException.class.getName()), line);
    assertFalse(line.contains("store offline"), "ER33-D1, no exception message: " + line);
    assertFalse(line.contains(record.keyHash()), "never the full hash: " + line);
    assertFalse(line.contains(ALICE.value()), line);
    assertFalse(line.contains("key-er33"), line);
  }
}
