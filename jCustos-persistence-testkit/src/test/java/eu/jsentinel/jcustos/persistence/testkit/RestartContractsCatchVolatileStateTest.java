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
package eu.jsentinel.jcustos.persistence.testkit;

import eu.jsentinel.jcustos.authentication.ApiKeyStore;
import eu.jsentinel.jcustos.authentication.InMemoryApiKeyStore;
import eu.jsentinel.jcustos.authentication.InMemoryRefreshTokenStore;
import eu.jsentinel.jcustos.authentication.InMemoryRememberMeTokenStore;
import eu.jsentinel.jcustos.authentication.RefreshTokenStore;
import eu.jsentinel.jcustos.authentication.RememberMeTokenStore;
import eu.jsentinel.jcustos.authorization.api.roles.InMemoryRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptStore;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptStore;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStore;
import eu.jsentinel.jcustos.credential.store.InMemoryCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.persistence.testkit.ForgetfulRestartBackend.Replay;
import eu.jsentinel.jcustos.ratelimiting.InMemoryRateLimitStore;
import eu.jsentinel.jcustos.ratelimiting.RateLimitStore;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.SessionStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.opentest4j.TestAbortedException;

import java.util.function.Supplier;

import static eu.jsentinel.jcustos.persistence.testkit.ForgetfulRestartBackend.forgetting;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Proves that the restart tests of SL199 recognise a store that keeps part of its security
 * state in process memory only, and that the restart hook cannot be left out.
 *
 * <p>Each faulty store is a {@link ForgetfulRestartBackend}: a real in-memory store whose calls
 * are logged and played into a fresh store on {@code reopen}, except the calls whose effect the
 * faulty store holds in a cache - a lockout, a block, an invalid-before mark, a revocation, a
 * compromise, an increment. With nothing forgotten the same backend passes the restart test, so
 * the failure is the lost state and not the proxy. A binding that overrides neither
 * {@code reopen} nor {@code processScoped} fails with {@link StoreRestart#UNDECLARED}, and the
 * shared-backend tests are aborted, not passed, while {@code secondNodeStore} returns the store
 * itself.</p>
 */
class RestartContractsCatchVolatileStateTest {

  /** Asserts that {@code test} passes with a faithful replay and fails with {@code expected} otherwise. */
  private static void catches(Executable faithful, Executable forgetful, String expected) {
    assertDoesNotThrow(faithful, "a restart that keeps everything passes");
    AssertionError failure = assertThrows(AssertionError.class, forgetful);
    assertTrue(String.valueOf(failure.getMessage()).contains(expected), failure.getMessage());
  }

  private static void undeclared(Executable test) {
    AssertionError failure = assertThrows(AssertionError.class, test);
    assertEquals(StoreRestart.UNDECLARED, failure.getMessage());
  }

  // ── login attempts ──────────────────────────────────────────────────

  private static LoginAttemptStoreContract loginAttempts(Replay<LoginAttemptStore> replay) {
    ForgetfulRestartBackend<LoginAttemptStore> backend =
        new ForgetfulRestartBackend<>(LoginAttemptStore.class, InMemoryLoginAttemptStore::new,
            replay);
    return new LoginAttemptStoreContract() {
      @Override
      public LoginAttemptStore newStore() {
        return backend.newStore();
      }

      @Override
      public LoginAttemptStore reopen(LoginAttemptStore store) {
        return backend.reopen(store);
      }
    };
  }

  @Test
  @DisplayName("SL199: a login-attempt store that caches its lockouts or unlocks fails the restart tests")
  void loginAttemptStoreWithVolatileLockouts() {
    catches(loginAttempts(forgetting())::sl199LockoutsSurviveARestart,
        loginAttempts(forgetting("completeFailure"))::sl199LockoutsSurviveARestart,
        "lockout was lost in the restart");
    catches(loginAttempts(forgetting())::sl199UnlockSurvivesARestart,
        loginAttempts(forgetting("resetAccount"))::sl199UnlockSurvivesARestart,
        "the unlock was lost in the restart");
    LoginAttemptStoreContract undeclared = InMemoryLoginAttemptStore::new;
    undeclared(undeclared::sl199LockoutsSurviveARestart);
    undeclared(undeclared::sl199UnlockSurvivesARestart);
    assertThrows(TestAbortedException.class, undeclared::sl199SecondNodeIsASharedBackend,
        "one instance is not a shared backend");
  }

  // ── rate limits ─────────────────────────────────────────────────────

  private static RateLimitStoreContract rateLimits(Replay<RateLimitStore> replay) {
    ForgetfulRestartBackend<RateLimitStore> backend =
        new ForgetfulRestartBackend<>(RateLimitStore.class, InMemoryRateLimitStore::new, replay);
    return new RateLimitStoreContract() {
      @Override
      public RateLimitStore newStore() {
        return backend.newStore();
      }

      @Override
      public RateLimitStore reopen(RateLimitStore store) {
        return backend.reopen(store);
      }
    };
  }

  @Test
  @DisplayName("SL199: a rate-limit store that caches its blocks or its events fails the restart test")
  void rateLimitStoreWithVolatileBlocks() {
    catches(rateLimits(forgetting())::sl199BlockAndFullWindowSurviveARestart,
        rateLimits(forgetting("block"))::sl199BlockAndFullWindowSurviveARestart,
        "the block was lost in the restart");
    assertThrows(AssertionError.class,
        rateLimits(forgetting("tryAdmit", "recordEvent"))::sl199BlockAndFullWindowSurviveARestart);
    RateLimitStoreContract undeclared = InMemoryRateLimitStore::new;
    undeclared(undeclared::sl199BlockAndFullWindowSurviveARestart);
    assertThrows(TestAbortedException.class, undeclared::sl199SecondNodeIsASharedBackend);
  }

  // ── refresh and remember-me tokens ──────────────────────────────────

  /** Plays the marking {@code deleteBySubject} as the plain one: the deletion is kept, the mark lost. */
  private static <S> Replay<S> forgettingTheMark() {
    return (fresh, method, args) -> {
      if (method.getName().equals("deleteBySubject") && args.length == 3) {
        fresh.getClass().getMethod("deleteBySubject", TenantId.class, SubjectId.class)
            .invoke(fresh, args[0], args[1]);
      } else {
        ForgetfulRestartBackend.invoke(fresh, method, args);
      }
    };
  }

  private static RefreshTokenStoreContract refreshTokens(Replay<RefreshTokenStore> replay) {
    ForgetfulRestartBackend<RefreshTokenStore> backend = new ForgetfulRestartBackend<>(
        RefreshTokenStore.class, InMemoryRefreshTokenStore::new, replay);
    return new RefreshTokenStoreContract() {
      @Override
      public RefreshTokenStore newStore() {
        return backend.newStore();
      }

      @Override
      public RefreshTokenStore reopen(RefreshTokenStore store) {
        return backend.reopen(store);
      }
    };
  }

  private static RememberMeTokenStoreContract rememberMeTokens(
      Replay<RememberMeTokenStore> replay) {
    ForgetfulRestartBackend<RememberMeTokenStore> backend = new ForgetfulRestartBackend<>(
        RememberMeTokenStore.class, InMemoryRememberMeTokenStore::new, replay);
    return new RememberMeTokenStoreContract() {
      @Override
      public RememberMeTokenStore newStore() {
        return backend.newStore();
      }

      @Override
      public RememberMeTokenStore reopen(RememberMeTokenStore store) {
        return backend.reopen(store);
      }
    };
  }

  @Test
  @DisplayName("SL199: token stores that cache the invalid-before mark fail the restart tests")
  void tokenStoresWithVolatileMarks() {
    catches(refreshTokens(forgetting())::sl199MarkAndRotationSurviveARestart,
        refreshTokens(forgettingTheMark())::sl199MarkAndRotationSurviveARestart,
        "the invalid-before mark was lost in the restart");
    assertThrows(AssertionError.class,
        refreshTokens(forgetting("rotate"))::sl199MarkAndRotationSurviveARestart);
    catches(rememberMeTokens(forgetting())::sl199MarkAndRotationTrailSurviveARestart,
        rememberMeTokens(forgettingTheMark())::sl199MarkAndRotationTrailSurviveARestart,
        "the invalid-before mark was lost in the restart");
    RefreshTokenStoreContract undeclaredRefresh = InMemoryRefreshTokenStore::new;
    undeclared(undeclaredRefresh::sl199MarkAndRotationSurviveARestart);
    RememberMeTokenStoreContract undeclaredRememberMe = InMemoryRememberMeTokenStore::new;
    undeclared(undeclaredRememberMe::sl199MarkAndRotationTrailSurviveARestart);
  }

  @Test
  @DisplayName("SC108: token stores that cache the mark, a revocation, a replacement or the trail fail the restart tests")
  void tokenStoresWithVolatileRecordState() {
    catches(refreshTokens(forgetting())::sc108InvalidBeforeMarkHoldsAfterARestart,
        refreshTokens(forgettingTheMark())::sc108InvalidBeforeMarkHoldsAfterARestart,
        "the invalid-before mark was lost in the restart");
    catches(refreshTokens(forgetting())::sc108RecordStateSurvivesARestart,
        refreshTokens(forgetting("markRevoked"))::sc108RecordStateSurvivesARestart,
        "the revocation was lost in the restart");
    catches(refreshTokens(forgetting())::sc108RecordStateSurvivesARestart,
        refreshTokens(forgetting("markReplaced"))::sc108RecordStateSurvivesARestart,
        "the replacement was lost in the restart");
    catches(rememberMeTokens(forgetting())::sc108InvalidBeforeMarkHoldsAfterARestart,
        rememberMeTokens(forgettingTheMark())::sc108InvalidBeforeMarkHoldsAfterARestart,
        "the invalid-before mark was lost in the restart");
    catches(rememberMeTokens(forgetting())::sc108RotationTrailSurvivesARestart,
        rememberMeTokens(forgetting("markRotated"))::sc108RotationTrailSurvivesARestart,
        "the rotation trail was lost in the restart");

    RefreshTokenStoreContract undeclaredRefresh = InMemoryRefreshTokenStore::new;
    undeclared(undeclaredRefresh::sc108InvalidBeforeMarkHoldsAfterARestart);
    undeclared(undeclaredRefresh::sc108RecordStateSurvivesARestart);
    RememberMeTokenStoreContract undeclaredRememberMe = InMemoryRememberMeTokenStore::new;
    undeclared(undeclaredRememberMe::sc108InvalidBeforeMarkHoldsAfterARestart);
    undeclared(undeclaredRememberMe::sc108RotationTrailSurvivesARestart);
  }

  // ── sessions, roles, API keys ───────────────────────────────────────

  @Test
  @DisplayName("SL199: a session store that caches revocations fails the restart test")
  void sessionStoreWithVolatileRevocations() {
    Replay<SessionStore> keepOnlyActive = (fresh, method, args) -> {
      if (!(method.getName().equals("save")
          && ((SessionRecord) args[0]).status() != SessionStatus.ACTIVE)) {
        ForgetfulRestartBackend.invoke(fresh, method, args);
      }
    };
    catches(sessions(forgetting())::sl199RevocationSurvivesARestart,
        sessions(keepOnlyActive)::sl199RevocationSurvivesARestart,
        "a revoked session is active again after a restart");
    SessionStoreContract undeclared = InMemorySessionStore::new;
    undeclared(undeclared::sl199RevocationSurvivesARestart);
  }

  private static SessionStoreContract sessions(Replay<SessionStore> replay) {
    ForgetfulRestartBackend<SessionStore> backend =
        new ForgetfulRestartBackend<>(SessionStore.class, InMemorySessionStore::new, replay);
    return new SessionStoreContract() {
      @Override
      public SessionStore newStore() {
        return backend.newStore();
      }

      @Override
      public SessionStore reopen(SessionStore store) {
        return backend.reopen(store);
      }
    };
  }

  @Test
  @DisplayName("SL199: a role store that caches revocations fails the restart test")
  void roleStoreWithVolatileRevocations() {
    catches(roles(forgetting())::sl199RevocationSurvivesARestart,
        roles(forgetting("revokeRole"))::sl199RevocationSurvivesARestart,
        "a revoked role came back");
    RoleAssignmentStoreContract undeclared = InMemoryRoleAssignmentStore::new;
    undeclared(undeclared::sl199RevocationSurvivesARestart);
  }

  private static RoleAssignmentStoreContract roles(Replay<RoleAssignmentStore> replay) {
    ForgetfulRestartBackend<RoleAssignmentStore> backend = new ForgetfulRestartBackend<>(
        RoleAssignmentStore.class, InMemoryRoleAssignmentStore::new, replay);
    return new RoleAssignmentStoreContract() {
      @Override
      public RoleAssignmentStore newStore() {
        return backend.newStore();
      }

      @Override
      public RoleAssignmentStore reopen(RoleAssignmentStore store) {
        return backend.reopen(store);
      }
    };
  }

  @Test
  @DisplayName("SL199: an API-key store that caches revocations fails the restart test")
  void apiKeyStoreWithVolatileRevocations() {
    catches(apiKeys(forgetting())::sl199RevocationSurvivesARestart,
        apiKeys(forgetting("revoke"))::sl199RevocationSurvivesARestart,
        "a revoked key is valid again after a restart");
    ApiKeyStoreContract undeclared = InMemoryApiKeyStore::new;
    undeclared(undeclared::sl199RevocationSurvivesARestart);
  }

  private static ApiKeyStoreContract apiKeys(Replay<ApiKeyStore> replay) {
    ForgetfulRestartBackend<ApiKeyStore> backend =
        new ForgetfulRestartBackend<>(ApiKeyStore.class, InMemoryApiKeyStore::new, replay);
    return new ApiKeyStoreContract() {
      @Override
      public ApiKeyStore newStore() {
        return backend.newStore();
      }

      @Override
      public ApiKeyStore reopen(ApiKeyStore store) {
        return backend.reopen(store);
      }
    };
  }

  // ── credentials and security versions ───────────────────────────────

  private static Supplier<CredentialStore> seeded(CredentialRecord... rows) {
    return () -> {
      InMemoryCredentialStore store = new InMemoryCredentialStore();
      for (CredentialRecord row : rows) {
        store.register(row);
      }
      return store;
    };
  }

  private static CredentialStoreContract credentials(Replay<CredentialStore> replay) {
    ForgetfulRestartBackend<CredentialStore> backend =
        new ForgetfulRestartBackend<>(CredentialStore.class, seeded(), replay);
    return new CredentialStoreContract() {
      @Override
      public CredentialStore newStore(CredentialRecord... rows) {
        return backend.newStore(seeded(rows));
      }

      @Override
      public CredentialStore reopen(CredentialStore store) {
        return backend.reopen(store);
      }
    };
  }

  @Test
  @DisplayName("SL199: a credential store that caches status changes fails the restart test")
  void credentialStoreWithVolatileCompromise() {
    catches(credentials(forgetting())::sl199CompromiseSurvivesARestart,
        credentials(forgetting("updateStatusIfCurrent"))::sl199CompromiseSurvivesARestart,
        "the compromised status was lost in the restart");
    CredentialStoreContract undeclared = rows -> seeded(rows).get();
    undeclared(undeclared::sl199CompromiseSurvivesARestart);
  }

  private static JCustosVersionStoreContract versions(Replay<JCustosVersionStore> replay) {
    ForgetfulRestartBackend<JCustosVersionStore> backend = new ForgetfulRestartBackend<>(
        JCustosVersionStore.class, InMemoryJCustosVersionStore::new, replay);
    return new JCustosVersionStoreContract() {
      @Override
      public JCustosVersionStore newStore() {
        return backend.newStore();
      }

      @Override
      public JCustosVersionStore reopen(JCustosVersionStore store) {
        return backend.reopen(store);
      }
    };
  }

  @Test
  @DisplayName("SL199: a version store that caches increments fails the restart test")
  void versionStoreWithVolatileIncrements() {
    catches(versions(forgetting())::sl199VersionDoesNotFallBackOnARestart,
        versions(forgetting("increment"))::sl199VersionDoesNotFallBackOnARestart,
        "the version fell back in the restart");
    JCustosVersionStoreContract undeclared = InMemoryJCustosVersionStore::new;
    undeclared(undeclared::sl199VersionDoesNotFallBackOnARestart);
  }
}
