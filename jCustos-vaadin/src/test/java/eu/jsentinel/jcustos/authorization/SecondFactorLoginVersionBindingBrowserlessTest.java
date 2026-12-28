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
package eu.jsentinel.jcustos.authorization;

import com.svenruppert.functional.result.Result;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.SecondFactorFailedAfterPassword;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.api.CurrentSubject;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.roles.InMemoryRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.roles.VersionBumpingRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener;
import eu.jsentinel.jcustos.credential.propagation.vaadin.VaadinSessionTokenCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionEnforcer;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import eu.jsentinel.jcustos.session.vaadin.VaadinJCustosVersionContext;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC020 (CWE-367, CWE-613): the security version of an account is bound to the login when its
 * password is verified. A password reset, a lockout or a revoked role while the second factor
 * is pending refuses the completion; a change after the password step that the completion does
 * not see is drift the first request of the session finds.
 *
 * <p>Browserless with a real Vaadin session, the real {@link InMemoryJCustosVersionStore}, the
 * real {@link RevokingCredentialChangeListener} and {@link VersionBumpingRoleAssignmentStore},
 * the real {@link JCustosVersionEnforcer}; a failing store is a JDK proxy. Until 00.86.00 the
 * completion read the version only then, and the session survived the change.
 */
@DisplayName("SC020 - the security version is bound at the password step")
class SecondFactorLoginVersionBindingBrowserlessTest extends BrowserlessTest {

  private static final Set<ProofMethod> TOTP = Set.of(ProofMethod.TOTP);
  private static final JCustosVersionKey ALICE =
      new JCustosVersionKey(TenantId.DEFAULT, SubjectId.of("alice"));

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);
    JCustosServiceResolver.setJCustosVersionStore(versions);
    // the test classpath carries the REST adapter's token store too; a Vaadin application
    // has the Vaadin one
    JCustosServiceResolver.setTokenCredentialStore(new VaadinSessionTokenCredentialStore());
  }

  @AfterEach
  void cleanUp() {
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("a password reset while the second factor is pending refuses the completion")
  void passwordResetWhilePending_refusesTheCompletion() {
    PendingSecondFactor pending = begin("alice");
    String sessionId = liveId();

    RevokingCredentialChangeListener.builder().versionStore(versions).build()
        .credentialChanged("alice", CredentialChangeListener.Cause.PASSWORD_RESET, Instant.now());

    Result<PendingSecondFactor, String> done =
        SecondFactorLogin.complete(pending, AuthenticationProof.totp(Instant.now()), null);

    assertEquals(SecondFactorLogin.CREDENTIAL_CHANGED, failureOf(done));
    assertTrue(CurrentSubject.current().isEmpty(), "nothing may be bound");
    assertEquals(sessionId, liveId(), "no rotation: the login did not complete");
    assertTrue(VaadinJCustosVersionContext.current(VaadinSession.getCurrent()).isEmpty(),
        "no snapshot is recorded");
    SecondFactorFailedAfterPassword refused = audit.single(SecondFactorFailedAfterPassword.class);
    assertEquals(SecondFactorLogin.CREDENTIAL_CHANGED, refused.failureCode());
    assertEquals("alice", refused.subjectId());
    assertEquals(Optional.of(pending.tenant()), audit.tenantOf(refused),
        "SC022: published in the audit tenant scope of the account");
    assertTrue(SecondFactorLogin.pending().isEmpty(), "the pending login is used up");
  }

  @Test
  @DisplayName("a role revoked while the second factor is pending refuses the completion")
  void roleRevokedWhilePending_refusesTheCompletion() {
    VersionBumpingRoleAssignmentStore roles =
        new VersionBumpingRoleAssignmentStore(new InMemoryRoleAssignmentStore(), versions);
    RoleAssignmentKey aliceRoles = new RoleAssignmentKey(TenantId.DEFAULT, SubjectId.of("alice"));
    roles.assignRole(aliceRoles, new RoleName("ADMIN"));
    PendingSecondFactor pending = begin("alice");

    assertTrue(roles.revokeRole(aliceRoles, new RoleName("ADMIN")));

    Result<PendingSecondFactor, String> done =
        SecondFactorLogin.complete(pending, AuthenticationProof.totp(Instant.now()), null);

    assertEquals(SecondFactorLogin.CREDENTIAL_CHANGED, failureOf(done));
    assertTrue(CurrentSubject.current().isEmpty());
  }

  @Test
  @DisplayName("a store that fails at begin refuses the pending login; nothing is held")
  void storeFailsAtBegin_refuses() {
    JCustosServiceResolver.setJCustosVersionStore(failingStore(new AtomicBoolean(true)));
    bind("alice");

    Result<PendingSecondFactor, String> begun =
        SecondFactorLogin.begin("alice", TOTP, SecondFactorLogin.DEFAULT_TIMEOUT);

    assertEquals(SecondFactorLogin.VERSION_UNAVAILABLE, failureOf(begun));
    assertTrue(SecondFactorLogin.pending().isEmpty(), "nothing is pending");
  }

  @Test
  @DisplayName("a store that fails at complete refuses the completion; nothing is bound")
  void storeFailsAtComplete_refuses() {
    AtomicBoolean failing = new AtomicBoolean(false);
    JCustosServiceResolver.setJCustosVersionStore(failingStore(failing));
    PendingSecondFactor pending = begin("alice");
    failing.set(true);

    Result<PendingSecondFactor, String> done =
        SecondFactorLogin.complete(pending, AuthenticationProof.totp(Instant.now()), null);

    assertEquals(SecondFactorLogin.VERSION_UNAVAILABLE, failureOf(done));
    assertTrue(CurrentSubject.current().isEmpty());
    assertEquals(SecondFactorLogin.VERSION_UNAVAILABLE,
        audit.single(SecondFactorFailedAfterPassword.class).failureCode());
  }

  @Test
  @DisplayName("SL212 a snapshot that cannot be recorded after the second factor refuses the login and ends the session")
  void snapshotCaptureFails_refusesTheLogin() {
    AtomicBoolean resolverDown = new AtomicBoolean(false);
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) subject -> {
      if (resolverDown.get()) {
        throw new IllegalStateException("directory unavailable for " + subject);
      }
      return SubjectId.of(subject);
    });
    PendingSecondFactor pending = begin("alice");

    // the directory goes away right after the rotation, before the snapshot is recorded
    Result<PendingSecondFactor, String> done = SecondFactorLogin.complete(pending,
        AuthenticationProof.totp(Instant.now()), (previous, current) -> resolverDown.set(true));

    assertEquals(SecondFactorLogin.SNAPSHOT_CAPTURE_FAILED, failureOf(done),
        "until 00.87.00 the login completed without a snapshot and was never checked for drift");
    assertTrue(CurrentSubject.current().isEmpty(), "nothing stays bound");
    assertTrue(VaadinJCustosVersionContext.current(VaadinSession.getCurrent()).isEmpty());
    assertEquals(1, audit.all(SessionInvalidated.class).stream()
        .filter(event -> LoginSessionRotation.REASON_SNAPSHOT_CAPTURE_FAILED.equals(event.reason()))
        .count(), "the end of the session is audited once, next to the rotation: " + audit.events());
    assertTrue(VaadinAuthenticationAssurance.current().isEmpty(), "no assurance is kept");
  }

  @Test
  @DisplayName("SC057 a resolver without a tenant after the second factor refuses the login: no snapshot under DEFAULT")
  void nullTenant_refusesTheLogin() {
    assertBrokenTenantRefusesTheLogin(subject -> null);
  }

  @Test
  @DisplayName("SC057 a resolver whose tenantFor throws after the second factor refuses the login and ends the session")
  void throwingTenantFor_refusesTheLogin() {
    assertBrokenTenantRefusesTheLogin(subject -> {
      throw new IllegalStateException("tenant directory failed for " + subject);
    });
  }

  /**
   * SC057: the tenant is known when the password is verified and goes missing right after the
   * rotation, before the snapshot is recorded - so the completion reaches the snapshot path of
   * {@link LoginSessionRotation#afterLogin} that {@code LoginView} shares.
   */
  private void assertBrokenTenantRefusesTheLogin(Function<String, TenantId> brokenTenant) {
    AtomicBoolean tenantBroken = new AtomicBoolean(false);
    JCustosServiceResolver.setSubjectIdResolver(new SubjectIdResolver<String>() {
      @Override public SubjectId resolve(String subject) { return SubjectId.of(subject); }
      @Override public TenantId tenantFor(String subject) {
        return tenantBroken.get() ? brokenTenant.apply(subject) : TenantId.DEFAULT;
      }
    });
    PendingSecondFactor pending = begin("alice");

    Result<PendingSecondFactor, String> done = SecondFactorLogin.complete(pending,
        AuthenticationProof.totp(Instant.now()), (previous, current) -> tenantBroken.set(true));

    assertEquals(SecondFactorLogin.SNAPSHOT_CAPTURE_FAILED, failureOf(done),
        "until 00.87.00 a missing tenant was filed under TenantId.DEFAULT");
    assertTrue(CurrentSubject.current().isEmpty(), "nothing stays bound");
    assertTrue(VaadinJCustosVersionContext.current(VaadinSession.getCurrent()).isEmpty(),
        "no snapshot that a bump of (DEFAULT, alice) could decide");
    assertEquals(1, audit.all(SessionInvalidated.class).stream()
        .filter(event -> LoginSessionRotation.REASON_SNAPSHOT_CAPTURE_FAILED.equals(event.reason()))
        .count(), audit.events().toString());
    assertTrue(VaadinAuthenticationAssurance.current().isEmpty(), "no assurance is kept");
  }

  @Test
  @DisplayName("a store registered only after begin: the pending login holds no version and is refused")
  void storeRegisteredAfterBegin_refuses() {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);
    JCustosServiceResolver.setTokenCredentialStore(new VaadinSessionTokenCredentialStore());
    PendingSecondFactor pending = begin("alice");
    JCustosServiceResolver.setJCustosVersionStore(versions);

    Result<PendingSecondFactor, String> done =
        SecondFactorLogin.complete(pending, AuthenticationProof.totp(Instant.now()), null);

    assertEquals(SecondFactorLogin.VERSION_UNAVAILABLE, failureOf(done));
    assertTrue(CurrentSubject.current().isEmpty());
  }

  @Test
  @DisplayName("control: without a change the login completes, the snapshot is the version of begin, a later reset is drift")
  void withoutChange_completes_laterResetIsDrift() {
    versions.increment(ALICE);
    PendingSecondFactor pending = begin("alice");

    Result<PendingSecondFactor, String> done =
        SecondFactorLogin.complete(pending, AuthenticationProof.totp(Instant.now()), null);

    assertTrue(done.isSuccess(), String.valueOf(done));
    assertEquals(Optional.of("alice"), SubjectStores.subjectStore().currentSubject(String.class));
    VaadinJCustosVersionContext.Snapshot snapshot =
        VaadinJCustosVersionContext.current(VaadinSession.getCurrent()).orElseThrow();
    assertEquals(new JCustosVersion(1), snapshot.snapshot());

    RevokingCredentialChangeListener.builder().versionStore(versions).build()
        .credentialChanged("alice", CredentialChangeListener.Cause.PASSWORD_RESET, Instant.now());
    assertInstanceOf(JCustosVersionEnforcer.EnforcementOutcome.SessionStale.class,
        new JCustosVersionEnforcer(versions, audit).enforce(snapshot.subjectId(), snapshot.tenant(),
            snapshot.snapshot(), "sid", "/app"));
  }

  @Test
  @DisplayName("control: without a version store the login completes as before")
  void withoutStore_completesAsBefore() {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);
    JCustosServiceResolver.setTokenCredentialStore(new VaadinSessionTokenCredentialStore());
    PendingSecondFactor pending = begin("alice");

    Result<PendingSecondFactor, String> done =
        SecondFactorLogin.complete(pending, AuthenticationProof.totp(Instant.now()), null);

    assertTrue(done.isSuccess(), String.valueOf(done));
    assertEquals(Optional.of("alice"), SubjectStores.subjectStore().currentSubject(String.class));
  }

  @Test
  @DisplayName("afterLogin with an expected version records it, so a raise before the rotation is drift")
  void afterLoginWithExpected_recordsTheExpectedVersion() {
    bind("alice");
    JCustosVersion atCheck = LoginSessionRotation.securityVersionOfBoundSubject().orElseThrow();
    versions.increment(ALICE);

    LoginSessionRotation.afterLogin(null, atCheck);

    VaadinJCustosVersionContext.Snapshot snapshot =
        VaadinJCustosVersionContext.current(VaadinSession.getCurrent()).orElseThrow();
    assertEquals(JCustosVersion.INITIAL, snapshot.snapshot());
    assertInstanceOf(JCustosVersionEnforcer.EnforcementOutcome.SessionStale.class,
        new JCustosVersionEnforcer(versions, audit).enforce(snapshot.subjectId(), snapshot.tenant(),
            snapshot.snapshot(), "sid", "/app"));
  }

  // ── helpers ──

  private static void bind(String subject) {
    SubjectStores.subjectStore().setCurrentSubject(subject, String.class);
  }

  private static PendingSecondFactor begin(String subject) {
    bind(subject);
    return SecondFactorLogin.begin(subject, TOTP, SecondFactorLogin.DEFAULT_TIMEOUT).getOrThrow();
  }

  private static String liveId() {
    return VaadinSession.getCurrent().getSession().getId();
  }

  private static String failureOf(Result<?, String> result) {
    assertTrue(result.isFailure(), "expected a refusal, got " + result);
    return result.fold(ignored -> null, code -> code);
  }

  /** A real in-memory store behind a JDK proxy whose {@code current} throws while {@code failing}. */
  private JCustosVersionStore failingStore(AtomicBoolean failing) {
    return (JCustosVersionStore) Proxy.newProxyInstance(JCustosVersionStore.class.getClassLoader(),
        new Class<?>[] {JCustosVersionStore.class}, (proxy, method, args) -> {
          if ("current".equals(method.getName()) && failing.get()) {
            throw new IllegalStateException("version store unavailable");
          }
          try {
            return method.invoke(versions, args);
          } catch (InvocationTargetException e) {
            throw e.getCause();
          }
        });
  }
}
