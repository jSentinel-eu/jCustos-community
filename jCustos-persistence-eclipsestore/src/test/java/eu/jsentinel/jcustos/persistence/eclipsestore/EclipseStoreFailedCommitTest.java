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
package eu.jsentinel.jcustos.persistence.eclipsestore;

import eu.jsentinel.jcustos.audit.AuditEnvelope;
import eu.jsentinel.jcustos.audit.AuditEventStore;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.LoginSucceeded;
import eu.jsentinel.jcustos.authentication.ApiKeyRecord;
import eu.jsentinel.jcustos.authentication.ApiKeyStore;
import eu.jsentinel.jcustos.authentication.RefreshTokenRecord;
import eu.jsentinel.jcustos.authentication.RefreshTokenStore;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptKey;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptStore;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptStore.AttemptLimits;
import eu.jsentinel.jcustos.credential.reset.ResetTokenRecord;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStatus;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStore;
import eu.jsentinel.jcustos.credential.token.TokenDigestRecord;
import eu.jsentinel.jcustos.credential.token.single.BasicSingleUseToken;
import eu.jsentinel.jcustos.credential.token.single.ClaimOutcome;
import eu.jsentinel.jcustos.credential.token.single.SiblingRule;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.persistence.eclipsestore.CommitFailingStorages.Opened;
import eu.jsentinel.jcustos.persistence.eclipsestore.testsupport.CommitFailingStorageManager;
import eu.jsentinel.jcustos.ratelimiting.RateLimitKey;
import eu.jsentinel.jcustos.ratelimiting.RateLimitStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.SessionStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL196 (CWE-460), decision SL196-D1: what a write operation of the Eclipse-Store security store
 * leaves behind when its transaction fails. An operation that grants - or both grants and takes
 * away - is taken back: memory holds the state before it, and no later write of another store
 * makes it durable. An operation that only takes access away keeps restricting in this process
 * and is written with the next successful transaction - the claim of a single-use token and of a
 * reset link among them, which only closes the token, and the audit append, which grants
 * nothing. Of the login-attempt store only the operator unlock is taken back, for the keys it
 * touched. Real storages in a temporary directory; the failing commits come from a real manager
 * behind a JDK proxy ({@link CommitFailingStorageManager}) or from a manager that was really
 * shut down. The interim token of the REST second factor is tested over the same manager in
 * {@code jCustos-dx-rest} ({@link CommitFailingStorages}).
 */
@DisplayName("SL196 - a failed commit takes a grant back and keeps a restriction")
class EclipseStoreFailedCommitTest {

  private static final Instant T0 = Instant.parse("2026-12-27T10:00:00Z");
  private static final Clock CLOCK = Clock.fixed(T0, ZoneOffset.UTC);
  private static final RoleName ADMIN = new RoleName("ADMIN");
  private static final RoleName EDITOR = new RoleName("EDITOR");
  private static final SubjectId ALICE = new SubjectId("alice");
  private static final SubjectId BOB = new SubjectId("bob");
  private static final RoleAssignmentKey ALICE_ROLES = new RoleAssignmentKey(TenantId.DEFAULT, ALICE);
  private static final RoleAssignmentKey BOB_ROLES = new RoleAssignmentKey(TenantId.DEFAULT, BOB);
  private static final RateLimitKey LIMIT_KEY = new RateLimitKey(TenantId.DEFAULT, "login");
  private static final LoginAttemptKey ACCOUNT = LoginAttemptKey.forAccount(TenantId.DEFAULT, "alice");
  private static final LoginAttemptKey TUPLE = new LoginAttemptKey(TenantId.DEFAULT, "bob", "198.51.100.4");
  private static final LoginAttemptKey OTHER = new LoginAttemptKey(TenantId.DEFAULT, "carol", "198.51.100.5");
  private static final TokenPurpose SINGLE_USE = new TokenPurpose("sl196-claim");
  private static final AttemptLimits LIMITS = new AttemptLimits(3, Duration.ofMinutes(15),
      Duration.ofMinutes(15), Duration.ofMinutes(1));

  @TempDir
  Path tempDir;

  /** A storage over the real manager of {@code tempDir}, whose commits the test can refuse. */
  private Opened openFailing(int maxEntries) {
    return CommitFailingStorages.open(tempDir, maxEntries, CLOCK);
  }

  private EclipseStoreJCustosStorage reopen() {
    return EclipseStoreJCustosStorage.openAt(tempDir);
  }

  private static SessionRecord session(String id, SessionStatus status) {
    return new SessionRecord(new SessionId(id), ALICE, TenantId.DEFAULT, T0, T0,
        JCustosVersion.INITIAL, status);
  }

  private static ApiKeyRecord apiKey(String hash) {
    return new ApiKeyRecord(hash, TenantId.DEFAULT, ALICE, "ci", Set.of(new PermissionName("read")),
        T0, Optional.empty(), Optional.empty(), Optional.empty());
  }

  private static RefreshTokenRecord refreshToken(String hash) {
    return new RefreshTokenRecord(hash, TenantId.DEFAULT, ALICE, T0, T0.plusSeconds(3600),
        Optional.empty(), Optional.empty());
  }

  @Test
  @DisplayName("a role assignment whose commit fails is gone in memory, and a later write of another store does not store it")
  void failedAssignmentIsTakenBack() {
    Opened opened = openFailing(EclipseStoreJCustosStorage.DEFAULT_MAX_ENTRIES_PER_STORE);
    try (EclipseStoreJCustosStorage storage = opened.storage()) {
      RoleAssignmentStore roles = storage.roleAssignmentStore();
      roles.assignRole(ALICE_ROLES, EDITOR);

      opened.failing().failNextCommits(1);
      assertThrows(IllegalStateException.class, () -> roles.assignRole(ALICE_ROLES, ADMIN));
      assertEquals(Set.of(EDITOR), roles.findRoles(ALICE_ROLES),
          "the failed assignment must not be in force in this process");
      assertThrows(IllegalStateException.class, () -> {
        opened.failing().failNextCommits(1);
        roles.assignRole(BOB_ROLES, ADMIN); // a new set in a new segment
      });
      assertEquals(Set.of(), roles.findRoles(BOB_ROLES));

      // an independent, successful write of another store - an anonymous rate-limit event
      storage.rateLimitStore().recordEvent(LIMIT_KEY, T0);
    }
    try (EclipseStoreJCustosStorage reopened = reopen()) {
      assertEquals(Set.of(EDITOR), reopened.roleAssignmentStore().findRoles(ALICE_ROLES),
          "the later write must not have stored the failed assignment");
      assertEquals(Set.of(), reopened.roleAssignmentStore().findRoles(BOB_ROLES));
    }
  }

  @Test
  @DisplayName("after a real shutdown: grants fail and are gone, revocations and failed logins keep restricting until the restart")
  void afterShutdown() {
    EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(tempDir);
    SessionStore sessions = storage.sessionStore();
    RoleAssignmentStore roles = storage.roleAssignmentStore();
    ApiKeyStore apiKeys = storage.apiKeyStore();
    LoginAttemptStore attempts = storage.loginAttemptStore();
    sessions.save(session("s1", SessionStatus.ACTIVE));

    storage.manager().shutdown();

    assertThrows(RuntimeException.class, () -> roles.assignRole(ALICE_ROLES, ADMIN));
    assertThrows(RuntimeException.class, () -> apiKeys.save(apiKey("k1")));
    assertThrows(RuntimeException.class,
        () -> sessions.save(session("s2", SessionStatus.ACTIVE)));
    assertThrows(RuntimeException.class,
        () -> sessions.save(session("s1", SessionStatus.REVOKED)));
    assertThrows(RuntimeException.class, () -> attempts.recordFailure(ACCOUNT, T0));

    assertEquals(Set.of(), roles.findRoles(ALICE_ROLES), "the grant is taken back");
    assertTrue(apiKeys.findByHash("k1").isEmpty(), "the new key is taken back");
    assertTrue(sessions.findById(new SessionId("s2")).isEmpty(), "the new session is taken back");
    assertEquals(List.of("s1"), sessions.findBySubject(TenantId.DEFAULT, ALICE).stream()
        .map(record -> record.sessionId().value()).toList(), "SC110: the index by account too");
    assertEquals(SessionStatus.REVOKED,
        sessions.findById(new SessionId("s1")).orElseThrow().status(),
        "a revocation keeps its effect in this process (decision SL196-D1)");
    assertEquals(1, attempts.failureCount(ACCOUNT),
        "a failed login keeps counting in this process (decision SL196-D1)");
    storage.close();

    try (EclipseStoreJCustosStorage reopened = reopen()) {
      assertEquals(Set.of(), reopened.roleAssignmentStore().findRoles(ALICE_ROLES));
      assertTrue(reopened.apiKeyStore().findByHash("k1").isEmpty());
      assertTrue(reopened.sessionStore().findById(new SessionId("s2")).isEmpty());
      assertEquals(SessionStatus.ACTIVE,
          reopened.sessionStore().findById(new SessionId("s1")).orElseThrow().status(),
          "nothing reached the disk after the shutdown");
      assertEquals(0, reopened.loginAttemptStore().failureCount(ACCOUNT));
    }
  }

  @Test
  @DisplayName("a revocation whose commit fails keeps restricting and is stored with the next successful write")
  void failedRevocationIsKeptAndStoredLater() {
    Opened opened = openFailing(EclipseStoreJCustosStorage.DEFAULT_MAX_ENTRIES_PER_STORE);
    try (EclipseStoreJCustosStorage storage = opened.storage()) {
      RoleAssignmentStore roles = storage.roleAssignmentStore();
      roles.assignRole(ALICE_ROLES, ADMIN);
      roles.assignRole(ALICE_ROLES, EDITOR);

      opened.failing().failNextCommits(2);
      assertThrows(IllegalStateException.class, () -> roles.revokeRole(ALICE_ROLES, ADMIN));
      // a grant failing after it is taken back alone: the kept revocation stays noted
      assertThrows(IllegalStateException.class, () -> roles.assignRole(BOB_ROLES, ADMIN));
      assertEquals(Set.of(EDITOR), roles.findRoles(ALICE_ROLES));
      assertEquals(Set.of(), roles.findRoles(BOB_ROLES));

      storage.rateLimitStore().recordEvent(LIMIT_KEY, T0); // the next successful write
    }
    try (EclipseStoreJCustosStorage reopened = reopen()) {
      assertEquals(Set.of(EDITOR), reopened.roleAssignmentStore().findRoles(ALICE_ROLES),
          "the kept revocation was written with the next successful write");
      assertEquals(Set.of(), reopened.roleAssignmentStore().findRoles(BOB_ROLES));
    }
  }

  @Test
  @DisplayName("a session that made room by eviction is taken back with the eviction; the order is kept")
  void failedSaveRestoresTheEvictedRecordInOrder() {
    Opened opened = openFailing(3);
    try (EclipseStoreJCustosStorage storage = opened.storage()) {
      SessionStore sessions = storage.sessionStore();
      sessions.save(session("a1", SessionStatus.ACTIVE));
      sessions.save(session("a2", SessionStatus.ACTIVE));
      sessions.save(session("a3", SessionStatus.ACTIVE));

      opened.failing().failNextCommits(1);
      assertThrows(IllegalStateException.class,
          () -> sessions.save(session("a4", SessionStatus.ACTIVE)));
      assertEquals(List.of("a1", "a2", "a3"),
          sessions.findAll().stream().map(record -> record.sessionId().value()).toList(),
          "the evicted session is back in its place, the new one is gone");
      assertEquals(List.of("a1", "a2", "a3"), sessions.findBySubject(TenantId.DEFAULT, ALICE)
              .stream().map(record -> record.sessionId().value()).toList(),
          "SC110: the index by account is rebuilt with the table");

      sessions.save(session("a5", SessionStatus.ACTIVE)); // evicts a1 for real
      assertEquals(List.of("a2", "a3", "a5"), sessions.findBySubject(TenantId.DEFAULT, ALICE)
          .stream().map(record -> record.sessionId().value()).toList());
    }
    try (EclipseStoreJCustosStorage reopened = reopen()) {
      assertEquals(List.of("a2", "a3", "a5"), reopened.sessionStore().findAll().stream()
          .map(record -> record.sessionId().value()).toList());
      assertEquals(List.of("a2", "a3", "a5"), reopened.sessionStore()
          .findBySubject(TenantId.DEFAULT, ALICE).stream()
          .map(record -> record.sessionId().value()).toList(), "SC110: rebuilt on open");
    }
  }

  @Test
  @DisplayName("a rotation whose commit fails leaves the old refresh token active and no successor")
  void failedRotationIsTakenBack() {
    Opened opened = openFailing(EclipseStoreJCustosStorage.DEFAULT_MAX_ENTRIES_PER_STORE);
    try (EclipseStoreJCustosStorage storage = opened.storage()) {
      RefreshTokenStore tokens = storage.refreshTokenStore();
      tokens.save(refreshToken("old"));

      opened.failing().failNextCommits(1);
      assertThrows(IllegalStateException.class,
          () -> tokens.rotate("old", refreshToken("successor"), T0));
      assertTrue(tokens.findByHash("old").orElseThrow().isActive(T0));
      assertTrue(tokens.findByHash("successor").isEmpty());

      assertTrue(tokens.rotate("old", refreshToken("successor"), T0), "the retry succeeds");
    }
    try (EclipseStoreJCustosStorage reopened = reopen()) {
      assertTrue(reopened.refreshTokenStore().findByHash("old").orElseThrow().isReplaced());
      assertTrue(reopened.refreshTokenStore().findByHash("successor").isPresent());
    }
  }

  @Test
  @DisplayName("a failed rate-limit purge is taken back; a failed audit append is kept and stored with the next write")
  void failedPurgeIsTakenBackAndFailedAppendIsKept() {
    Opened opened = openFailing(EclipseStoreJCustosStorage.DEFAULT_MAX_ENTRIES_PER_STORE);
    try (EclipseStoreJCustosStorage storage = opened.storage()) {
      RateLimitStore limits = storage.rateLimitStore();
      for (int i = 0; i < 100; i++) {
        limits.recordEvent(LIMIT_KEY, T0.plusSeconds(i));
      }
      AuditEventStore audit = storage.auditEventStore();

      opened.failing().failNextCommits(2);
      assertThrows(IllegalStateException.class,
          () -> limits.purgeOlderThan(T0.plusSeconds(90)));
      assertThrows(IllegalStateException.class,
          () -> audit.append(TenantId.DEFAULT, new LoginSucceeded(T0, "alice", "127.0.0.1", "s1")));
      assertEquals(100, limits.countSince(LIMIT_KEY, T0), "the purge is taken back");
      List<AuditEnvelope> stored = audit.query(TenantId.DEFAULT, AuditQuery.all());
      assertEquals(1, stored.size(),
          "the append grants nothing and keeps its evidence (decision SL196-D1)");

      limits.recordEvent(LIMIT_KEY, T0.plusSeconds(100)); // the next successful write
    }
    try (EclipseStoreJCustosStorage reopened = reopen()) {
      assertEquals(101, reopened.rateLimitStore().countSince(LIMIT_KEY, T0));
      assertEquals(1, reopened.auditEventStore().query(TenantId.DEFAULT, AuditQuery.all()).size(),
          "the kept append was stored with the next successful write");
    }
  }
  @Test
  @DisplayName("a single-use token claimed while the storage cannot write stays closed, and its retired siblings stay retired")
  void claimedSingleUseTokenStaysClosed() {
    Opened opened = openFailing(EclipseStoreJCustosStorage.DEFAULT_MAX_ENTRIES_PER_STORE);
    TokenOwner owner = new TokenOwner(TenantId.DEFAULT, "alice");
    BasicSingleUseToken first = singleUse(owner, "first");
    BasicSingleUseToken second = singleUse(owner, "second");
    try (EclipseStoreJCustosStorage storage = opened.storage()) {
      SingleUseTokenStore<BasicSingleUseToken> tokens =
          storage.singleUseTokenStore(BasicSingleUseToken.class);
      assertTrue(tokens.issueReplacingOpen(owner, List.of(first, second), T0, SiblingRule.NONE)
          .isSuccess());

      opened.failing().failNextCommits(1);
      assertThrows(IllegalStateException.class,
          () -> tokens.claim(first, T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
      assertEquals(SingleUseState.CONSUMED,
          tokens.find(SINGLE_USE, "first").orElseThrow().state(),
          "a claim only closes the token and keeps its effect (decision SL196-D1)");
      assertEquals(SingleUseState.RETIRED,
          tokens.find(SINGLE_USE, "second").orElseThrow().state());
      assertTrue(tokens.claim(first, T0, SiblingRule.NONE)
          instanceof ClaimOutcome.AlreadyUsed<BasicSingleUseToken>, "no second redemption");
    }
    try (EclipseStoreJCustosStorage reopened = reopen()) {
      SingleUseTokenStore<BasicSingleUseToken> tokens =
          reopened.singleUseTokenStore(BasicSingleUseToken.class);
      assertEquals(SingleUseState.CONSUMED,
          tokens.find(SINGLE_USE, "first").orElseThrow().state(),
          "the kept claim was stored with the next successful write");
    }
  }

  private static BasicSingleUseToken singleUse(TokenOwner owner, String lookupKey) {
    return new BasicSingleUseToken(SINGLE_USE, owner, lookupKey, new byte[0], T0,
        T0.plusSeconds(600), SingleUseState.OPEN, 0L);
  }

  @Test
  @DisplayName("a reset link claimed while the storage cannot write stays used")
  void claimedResetLinkStaysUsed() {
    Opened opened = openFailing(EclipseStoreJCustosStorage.DEFAULT_MAX_ENTRIES_PER_STORE);
    try (EclipseStoreJCustosStorage storage = opened.storage()) {
      ResetTokenStore links = storage.resetTokenStore();
      links.save(new ResetTokenRecord(new TokenDigestRecord("selector-1", new byte[] {7, 8, 9}),
          "alice", T0, T0.plusSeconds(3600), ResetTokenStatus.ISSUED, 1L));

      opened.failing().failNextCommits(1);
      assertThrows(IllegalStateException.class, () -> links.consumeRetiringOpenTokens("selector-1"));
      assertEquals(ResetTokenStatus.CONSUMED, links.findBySelector("selector-1").orElseThrow().status(),
          "a claim only closes the link and keeps its effect (decision SL196-D1)");
      assertTrue(links.consumeRetiringOpenTokens("selector-1").isEmpty(), "no second claim");
    }
    try (EclipseStoreJCustosStorage reopened = reopen()) {
      assertEquals(ResetTokenStatus.CONSUMED,
          reopened.resetTokenStore().findBySelector("selector-1").orElseThrow().status());
    }
  }

  @Test
  @DisplayName("a failed overview, abandoned attempt or success keeps the attempts in flight of every key")
  void failedReliefKeepsAttemptsInFlight() {
    Opened opened = openFailing(EclipseStoreJCustosStorage.DEFAULT_MAX_ENTRIES_PER_STORE);
    try (EclipseStoreJCustosStorage storage = opened.storage()) {
      LoginAttemptStore attempts = storage.loginAttemptStore();
      for (int slot = 0; slot < LIMITS.failureThreshold(); slot++) {
        assertFalse(attempts.tryBeginAttempt(TUPLE, T0, LIMITS).blocked());
      }
      assertTrue(attempts.tryBeginAttempt(TUPLE, T0, LIMITS).blocked(), "the gate is full");

      opened.failing().failNextCommits(Integer.MAX_VALUE);
      // a restriction that fails stays noted, so every later operation has to commit
      assertThrows(IllegalStateException.class, () -> attempts.recordFailure(OTHER, T0));
      assertThrows(IllegalStateException.class,
          () -> attempts.lockedKeys(T0, 10, LIMITS, LIMITS));
      assertThrows(IllegalStateException.class, () -> attempts.abandonAttempt(OTHER, T0));
      assertThrows(IllegalStateException.class,
          () -> attempts.completeSuccess(OTHER, T0, LIMITS));
      opened.failing().failNextCommits(0);

      assertTrue(attempts.tryBeginAttempt(TUPLE, T0, LIMITS).blocked(),
          "the attempts in flight of another key must not be forgotten");
    }
  }

  @Test
  @DisplayName("a failed operator unlock is taken back for its account and leaves other keys alone")
  void failedUnlockIsTakenBackForItsAccountOnly() {
    Opened opened = openFailing(EclipseStoreJCustosStorage.DEFAULT_MAX_ENTRIES_PER_STORE);
    try (EclipseStoreJCustosStorage storage = opened.storage()) {
      LoginAttemptStore attempts = storage.loginAttemptStore();
      for (int failure = 0; failure < LIMITS.failureThreshold(); failure++) {
        assertFalse(attempts.tryBeginAttempt(ACCOUNT, T0, LIMITS).blocked());
        attempts.completeFailure(ACCOUNT, T0, LIMITS);
      }
      assertTrue(attempts.tryBeginAttempt(ACCOUNT, T0, LIMITS).blocked(), "the account is locked");
      for (int slot = 0; slot < LIMITS.failureThreshold(); slot++) {
        assertFalse(attempts.tryBeginAttempt(TUPLE, T0, LIMITS).blocked());
      }

      opened.failing().failNextCommits(1);
      assertThrows(IllegalStateException.class,
          () -> attempts.resetAccount(TenantId.DEFAULT, "alice", T0));
      assertThrows(IllegalStateException.class, () -> {
        opened.failing().failNextCommits(1);
        attempts.reset(ACCOUNT);
      });

      assertEquals(LIMITS.failureThreshold(), attempts.failureCount(ACCOUNT));
      assertTrue(attempts.tryBeginAttempt(ACCOUNT, T0, LIMITS).blocked(),
          "the failed unlock is taken back: the lockout stays in force");
      assertTrue(attempts.tryBeginAttempt(TUPLE, T0, LIMITS).blocked(),
          "the attempts in flight of the other key are kept");

      assertEquals(1, attempts.resetAccount(TenantId.DEFAULT, "alice", T0), "the retry unlocks");
      assertFalse(attempts.tryBeginAttempt(ACCOUNT, T0, LIMITS).blocked());
    }
  }
}
