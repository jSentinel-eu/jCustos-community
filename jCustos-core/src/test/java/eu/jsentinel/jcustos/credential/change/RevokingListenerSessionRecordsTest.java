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
package eu.jsentinel.jcustos.credential.change;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.StoreBackedSubjectSessionRegistry;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.logout.SubjectSessionRegistry;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.SessionStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC047 (CWE-613): {@link RevokingCredentialChangeListener.Builder#sessions} marks the session
 * records of the account {@code REVOKED} after every credential change, so that a stack that
 * checks its sessions against the session store (the REST filter chain) ends them without a
 * version filter. Real in-memory session store and store-backed registry; the failing store is
 * a JDK dynamic proxy over the real one. No mocks.
 */
@DisplayName("SC047: RevokingCredentialChangeListener revokes the session records")
class RevokingListenerSessionRecordsTest {

  static final Instant AT = Instant.parse("2026-12-22T09:00:00Z");
  static final TenantId ACME = new TenantId("acme");
  static final SubjectId ALICE = SubjectId.of("alice");
  static final SubjectId BOB = SubjectId.of("bob");

  final InMemorySessionStore store = new InMemorySessionStore();
  final InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
  final Clock clock = Clock.fixed(AT, ZoneOffset.UTC);

  void session(String id, SubjectId subject, TenantId tenant, SessionStatus status) {
    store.save(new SessionRecord(new SessionId(id), subject, tenant, AT.minusSeconds(60),
        AT.minusSeconds(30), JCustosVersion.INITIAL, status));
  }

  SessionStatus status(String id) {
    return store.findById(new SessionId(id)).orElseThrow().status();
  }

  @ParameterizedTest
  @EnumSource(CredentialChangeListener.Cause.class)
  @DisplayName("every cause revokes the account's active and expired records, not bob's")
  void everyCause_revokesTheRecords(CredentialChangeListener.Cause cause) {
    session("alice-1", ALICE, TenantId.DEFAULT, SessionStatus.ACTIVE);
    session("alice-2", ALICE, TenantId.DEFAULT, SessionStatus.EXPIRED);
    session("bob-1", BOB, TenantId.DEFAULT, SessionStatus.ACTIVE);
    RevokingCredentialChangeListener listener = RevokingCredentialChangeListener.builder()
        .versionStore(versions)
        .sessions(new StoreBackedSubjectSessionRegistry(store, TenantId.DEFAULT, clock))
        .failClosed().build();
    assertTrue(listener.revokesSessionRecords());

    listener.credentialChanged("alice", cause, AT);

    assertEquals(SessionStatus.REVOKED, status("alice-1"));
    assertEquals(SessionStatus.REVOKED, status("alice-2"));
    assertEquals(SessionStatus.ACTIVE, status("bob-1"), "bob keeps his session");
    assertEquals(0, listener.emptyRevocationCount(), "the step revoked something");
  }

  @Test
  @DisplayName("a change with a tenant revokes in that tenant only; the resolver names the subject")
  void tenantOfTheChange_andResolver() {
    SubjectId uid = SubjectId.of("uid-alice");
    session("acme-1", uid, ACME, SessionStatus.ACTIVE);
    session("default-1", uid, TenantId.DEFAULT, SessionStatus.ACTIVE);
    RevokingCredentialChangeListener listener = RevokingCredentialChangeListener.builder()
        .versionStore(versions)
        .sessions(new StoreBackedSubjectSessionRegistry(store, ACME, clock))
        .subjectResolver(username -> SubjectId.of("uid-" + username))
        .failClosed().build();

    listener.credentialChanged(ACME, "alice", CredentialChangeListener.Cause.ACCOUNT_DISABLED,
        AT);

    assertEquals(SessionStatus.REVOKED, status("acme-1"));
    assertEquals(SessionStatus.ACTIVE, status("default-1"),
        "the same subject id in another tenant keeps its session");
  }

  @Test
  @DisplayName("an account without a record counts as an empty revocation")
  void noRecord_isAnEmptyRevocation() {
    RevokingCredentialChangeListener listener = RevokingCredentialChangeListener.builder()
        .versionStore(versions)
        .sessions(new StoreBackedSubjectSessionRegistry(store, TenantId.DEFAULT, clock))
        .build();

    listener.credentialChanged("alice", CredentialChangeListener.Cause.PASSWORD_CHANGED, AT);

    assertEquals(1, listener.emptyRevocationCount());
  }

  @Test
  @DisplayName("fail-closed: a failing session store is reported, the version is still raised")
  void failClosed_reportsAFailingStore() {
    session("alice-1", ALICE, TenantId.DEFAULT, SessionStatus.ACTIVE);
    SessionStore broken = (SessionStore) Proxy.newProxyInstance(
        SessionStore.class.getClassLoader(), new Class<?>[]{SessionStore.class},
        (proxy, method, args) -> {
          if (method.getName().equals("save")) {
            throw new IllegalStateException("session store down");
          }
          try {
            return method.invoke(store, args);
          } catch (InvocationTargetException e) {
            throw e.getCause();
          }
        });
    RevokingCredentialChangeListener listener = RevokingCredentialChangeListener.builder()
        .versionStore(versions)
        .sessions(new StoreBackedSubjectSessionRegistry(broken, TenantId.DEFAULT, clock))
        .failClosed().build();

    IllegalStateException reported = assertThrows(IllegalStateException.class,
        () -> listener.credentialChanged("alice",
            CredentialChangeListener.Cause.ACCOUNT_COMPROMISED, AT));

    assertTrue(reported.getMessage().contains(
        RevokingCredentialChangeListener.SESSION_RECORD_STEP), reported.getMessage());
    assertEquals(new JCustosVersion(1), versions.current(new JCustosVersionKey(TenantId.DEFAULT,
        ALICE)));
    assertEquals(0, listener.emptyRevocationCount(), "a failed step is no empty revocation");
  }

  @Test
  @DisplayName("a registry that answers null is a failed step")
  void nullAnswer_isAFailedStep() {
    SubjectSessionRegistry nulling = new SubjectSessionRegistry() {
      @Override
      public void register(SubjectId subjectId, String sessionId) {
      }

      @Override
      public void unregister(SubjectId subjectId, String sessionId) {
      }

      @Override
      public java.util.Collection<String> sessionsOf(SubjectId subjectId) {
        return java.util.List.of();
      }

      @Override
      public java.util.Collection<String> clearAll(SubjectId subjectId) {
        return null;
      }
    };
    RevokingCredentialChangeListener listener = RevokingCredentialChangeListener.builder()
        .versionStore(versions).sessions(nulling).failClosed().build();

    assertThrows(IllegalStateException.class, () -> listener.credentialChanged("alice",
        CredentialChangeListener.Cause.PASSWORD_RESET, AT));
  }

  @Test
  @DisplayName("SC047-D1: fail-closed still needs the version store - the session step does not replace it")
  void failClosed_stillNeedsTheVersionStore() {
    assertThrows(IllegalStateException.class, () -> RevokingCredentialChangeListener.builder()
        .sessions(new StoreBackedSubjectSessionRegistry(store, TenantId.DEFAULT, clock))
        .failClosed().build());
    RevokingCredentialChangeListener lenient = RevokingCredentialChangeListener.builder()
        .sessions(new StoreBackedSubjectSessionRegistry(store, TenantId.DEFAULT, clock)).build();
    assertTrue(lenient.revokesSessionRecords());
    assertFalse(lenient.endsSessions(), "endsSessions still means the version store");
  }
}
