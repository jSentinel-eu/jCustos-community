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
import com.vaadin.flow.internal.CurrentInstance;
import com.vaadin.flow.server.VaadinRequest;
import com.vaadin.flow.server.VaadinServletRequest;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.audit.SecondFactorFailedAfterPassword;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.api.CurrentSubject;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.propagation.BearerToken;
import eu.jsentinel.jcustos.credential.propagation.TokenCredential;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S4a (00.86.00, Architecture-WebAuthn 5.2, 6.10; CWE-287, CWE-384): {@link SecondFactorLogin}
 * keeps a login between its password and its second factor. Nothing is bound and nothing is
 * rotated before the second factor; the state is single-use, expires, is tied to the session
 * id it was created under and ends with every completed login and every teardown.
 *
 * <p>Browserless with real Vaadin sessions, the subject store and token store of the Vaadin
 * adapter, the real {@link LoginSessionRotation} and the real in-memory assurance store; no
 * mocks.
 */
@DisplayName("S4a - SecondFactorLogin")
class SecondFactorLoginBrowserlessTest extends BrowserlessTest {

  private static final Set<ProofMethod> KEY_AND_TOTP =
      Set.of(ProofMethod.SECURITY_KEY, ProofMethod.TOTP);

  private static final String TOTP_INVALID = "totp/code-invalid";

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final InMemoryAuthenticationAssuranceStore assurances =
      new InMemoryAuthenticationAssuranceStore();

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);
  }

  @AfterEach
  void cleanUp() {
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.resetAll();
  }

  private static void bind(String subject) {
    SubjectStores.subjectStore().setCurrentSubject(subject, String.class);
  }

  private static Optional<String> boundSubject() {
    return SubjectStores.subjectStore().currentSubject(String.class);
  }

  private static String liveId() {
    return VaadinSession.getCurrent().getSession().getId();
  }

  private static TokenCredentialStore tokens() {
    return JCustosServiceResolver.findTokenCredentialStore().orElseThrow();
  }

  private static PendingSecondFactor begin(String subject) {
    bind(subject);
    return SecondFactorLogin.begin(subject, KEY_AND_TOTP, SecondFactorLogin.DEFAULT_TIMEOUT)
        .getOrThrow();
  }

  private static List<String> rotationAudits(RecordingAuditSink sink) {
    return sink.events().stream().filter(SessionInvalidated.class::isInstance)
        .map(e -> ((SessionInvalidated) e).reason()).toList();
  }

  // ── begin ──

  @Test
  @DisplayName("begin takes the bound subject out of the session; nothing is rotated and nothing audited")
  void begin_unbindsWithoutRotation() {
    String before = liveId();
    Instant start = Instant.now();

    PendingSecondFactor pending = begin("alice");

    assertTrue(boundSubject().isEmpty(), "no subject may be bound before the second factor");
    assertTrue(CurrentSubject.current().isEmpty());
    assertEquals(before, liveId(), "the session id rotates only after the second factor");
    assertTrue(rotationAudits(audit).isEmpty(), "no post-login sequence has run");
    assertEquals(TenantId.DEFAULT, pending.tenant());
    assertEquals(SubjectId.of("alice"), pending.subject());
    assertEquals("alice", pending.username());
    assertEquals(Set.of(ProofMethod.SECURITY_KEY, ProofMethod.TOTP), pending.factors());
    assertEquals(0, pending.failures());
    assertFalse(pending.passwordVerifiedAt().isBefore(start));
    assertEquals(SecondFactorLogin.DEFAULT_TIMEOUT,
        Duration.between(pending.passwordVerifiedAt(), pending.expiresAt()));
    assertEquals(Optional.of(pending), SecondFactorLogin.pending());
  }

  @Test
  @DisplayName("begin without a bound subject sets up nothing")
  void begin_withoutSubject() {
    Result<PendingSecondFactor, String> begun =
        SecondFactorLogin.begin("alice", KEY_AND_TOTP, SecondFactorLogin.DEFAULT_TIMEOUT);

    assertEquals(Optional.of(SecondFactorLogin.NO_SUBJECT), failureOf(begun));
    assertEquals(Optional.empty(), SecondFactorLogin.pending());
  }

  @Test
  @DisplayName("begin refuses a timeout that is not positive or longer than MAX_TIMEOUT, and a factor that is no second factor")
  void begin_validates() {
    bind("alice");
    assertThrows(IllegalArgumentException.class,
        () -> SecondFactorLogin.begin("alice", KEY_AND_TOTP, Duration.ZERO));
    assertThrows(IllegalArgumentException.class, () -> SecondFactorLogin.begin("alice",
        KEY_AND_TOTP, SecondFactorLogin.MAX_TIMEOUT.plusSeconds(1)));
    assertThrows(IllegalArgumentException.class, () -> SecondFactorLogin.begin("alice",
        Set.of(ProofMethod.PASSWORD), SecondFactorLogin.DEFAULT_TIMEOUT));
    assertEquals(Optional.of("alice"), boundSubject(), "a refused begin changes nothing");
  }

  @Test
  @DisplayName("a token credential bound by the credential check waits with the login and comes back after it")
  void begin_movesTheTokenCredential() {
    TokenCredential token = new BearerToken("backend-token-1");
    tokens().bind(token);

    PendingSecondFactor pending = begin("alice");
    assertEquals(Optional.empty(), tokens().current(), "the token is no credential before the second factor");

    SecondFactorLogin.complete(pending, AuthenticationProof.totp(Instant.now()), null).getOrThrow();

    assertEquals(Optional.of(token), tokens().current());
  }

  // ── complete ──

  @Test
  @DisplayName("complete binds the subject, rotates the session id once and ends the pending state")
  void complete_bindsAndRotates() {
    PendingSecondFactor pending = begin("alice");
    String before = liveId();
    String[] rotated = new String[2];

    Result<PendingSecondFactor, String> completed = SecondFactorLogin.complete(pending,
        AuthenticationProof.deviceBoundKey(Instant.now(), true),
        (previous, current) -> {
          rotated[0] = previous;
          rotated[1] = current;
        });

    assertEquals(Optional.of(pending), completed.toOptional());
    assertEquals(Optional.of("alice"), boundSubject());
    assertNotEquals(before, liveId(), "the session id rotates after the second factor");
    assertEquals(before, rotated[0]);
    assertEquals(liveId(), rotated[1]);
    assertEquals(1, rotationAudits(audit).size(), "one rotation: " + rotationAudits(audit));
    assertEquals(Optional.empty(), SecondFactorLogin.pending());
  }

  @Test
  @DisplayName("complete records the password, dated when it was verified, and the second factor")
  void complete_recordsBothProofs() {
    VaadinAuthenticationAssurance.useStore(assurances);
    PendingSecondFactor pending = begin("alice");
    Instant verified = Instant.now();

    SecondFactorLogin.complete(pending, AuthenticationProof.totp(verified), null).getOrThrow();

    AuthenticationAssurance assurance = assurances
        .find(SessionId.of(SessionRef.of(liveId()))).orElseThrow();
    assertEquals(SubjectId.of("alice"), assurance.subject());
    assertEquals(Optional.of(pending.passwordVerifiedAt()),
        assurance.proof(ProofMethod.PASSWORD).map(AuthenticationProof::at));
    assertEquals(Optional.of(verified),
        assurance.proof(ProofMethod.TOTP).map(AuthenticationProof::at));
  }

  @Test
  @DisplayName("no proof is recorded before the second factor")
  void begin_recordsNoProof() {
    VaadinAuthenticationAssurance.useStore(assurances);
    begin("alice");

    assertEquals(Optional.empty(), assurances.find(SessionId.of(SessionRef.of(liveId()))));
  }

  @Test
  @DisplayName("the pending state is single-use: a second complete finds nothing")
  void complete_isSingleUse() {
    PendingSecondFactor pending = begin("alice");
    SecondFactorLogin.complete(pending, AuthenticationProof.totp(Instant.now()), null)
        .getOrThrow();
    CurrentSubject.clear();

    Result<PendingSecondFactor, String> again =
        SecondFactorLogin.complete(pending, AuthenticationProof.totp(Instant.now()), null);

    assertEquals(Optional.of(SecondFactorLogin.NOT_PENDING), failureOf(again));
    assertTrue(boundSubject().isEmpty());
  }

  @Test
  @DisplayName("a factor the pending login does not offer binds nothing and drops the login")
  void complete_withFactorNotOffered() {
    bind("alice");
    PendingSecondFactor pending = SecondFactorLogin.begin("alice",
        Set.of(ProofMethod.SECURITY_KEY), SecondFactorLogin.DEFAULT_TIMEOUT).getOrThrow();

    Result<PendingSecondFactor, String> completed =
        SecondFactorLogin.complete(pending, AuthenticationProof.totp(Instant.now()), null);

    assertEquals(Optional.of(SecondFactorLogin.FACTOR_NOT_OFFERED), failureOf(completed));
    assertTrue(boundSubject().isEmpty());
    assertEquals(Optional.empty(), SecondFactorLogin.pending());
  }

  @Test
  @DisplayName("without a pending login complete binds nothing")
  void complete_withoutPending() {
    assertEquals(Optional.of(SecondFactorLogin.NOT_PENDING), failureOf(
        SecondFactorLogin.complete(stateOf("alice"), AuthenticationProof.totp(Instant.now()),
            null)));
    assertTrue(boundSubject().isEmpty());
    assertTrue(rotationAudits(audit).isEmpty());
  }

  @Test
  @DisplayName("XR09-2: when the session id cannot rotate after the second factor, the session is ended")
  void complete_withoutRotation_endsTheSession() {
    PendingSecondFactor pending = begin("alice");
    VaadinRequest request = VaadinRequest.getCurrent();
    Result<PendingSecondFactor, String> completed;
    // no request is bound: there is nothing whose session id could be changed
    CurrentInstance.set(VaadinRequest.class, null);
    try {
      completed = SecondFactorLogin.complete(pending, AuthenticationProof.totp(Instant.now()),
          null);
    } finally {
      CurrentInstance.set(VaadinRequest.class, request);
    }

    assertEquals(Optional.of(SecondFactorLogin.ROTATION_FAILED), failureOf(completed));
    assertTrue(boundSubject().isEmpty());
    assertEquals(List.of(LoginSessionRotation.REASON_ROTATION_FAILED), rotationAudits(audit));
  }

  // ── lifetime ──

  @Test
  @DisplayName("an expired pending login is gone and cannot be completed")
  void expired() {
    bind("alice");
    Instant start = Instant.now().minus(Duration.ofMinutes(3));
    PendingSecondFactor pending = SecondFactorLogin
        .begin("alice", KEY_AND_TOTP, Duration.ofMinutes(2), start).getOrThrow();

    assertEquals(Optional.empty(), SecondFactorLogin.pending());
    assertNull(sessionAttribute(), "an expired state is removed when it is found");
    assertEquals(Optional.of(SecondFactorLogin.NOT_PENDING), failureOf(
        SecondFactorLogin.complete(pending, AuthenticationProof.totp(Instant.now()), null)));
    assertTrue(boundSubject().isEmpty());
  }

  @Test
  @DisplayName("the state is valid until expiresAt, not from it on")
  void expiryBoundary() {
    PendingSecondFactor pending = begin("alice");

    assertTrue(SecondFactorLogin.pending(pending.expiresAt().minusMillis(1)).isPresent());
    assertEquals(Optional.empty(), SecondFactorLogin.pending(pending.expiresAt()));
  }

  @Test
  @DisplayName("CWE-384: a session whose id changed holds no pending login any more")
  void sessionIdChange_dropsThePendingLogin() {
    PendingSecondFactor pending = begin("alice");
    ((VaadinServletRequest) VaadinRequest.getCurrent()).getHttpServletRequest().changeSessionId();

    assertEquals(Optional.empty(), SecondFactorLogin.pending());
    assertEquals(Optional.of(SecondFactorLogin.NOT_PENDING), failureOf(
        SecondFactorLogin.complete(pending, AuthenticationProof.totp(Instant.now()), null)));
  }

  @Test
  @DisplayName("a login that completes by another route (afterLogin) ends the pending login")
  void anotherLogin_endsThePendingLogin() {
    begin("alice");
    bind("bob");

    LoginSessionRotation.afterLogin();

    assertEquals(Optional.empty(), SecondFactorLogin.pending());
    assertEquals(Optional.of("bob"), boundSubject());
  }

  @Test
  @DisplayName("tearing the identity down (undoLogin, revocation) ends the pending login")
  void teardown_endsThePendingLogin() {
    begin("alice");
    VaadinSession session = VaadinSession.getCurrent();

    VaadinSessionRevocation.endCurrentSession("test");

    session.lock();
    try {
      assertNull(session.getAttribute(SecondFactorLogin.SESSION_ATTRIBUTE));
    } finally {
      session.unlock();
    }
  }

  @Test
  @DisplayName("abandon drops the pending login")
  void abandon() {
    begin("alice");

    assertTrue(SecondFactorLogin.abandon());
    assertFalse(SecondFactorLogin.abandon());
    assertEquals(Optional.empty(), SecondFactorLogin.pending());
    assertTrue(boundSubject().isEmpty());
  }

  @Test
  @DisplayName("failures are counted and audited as SecondFactorFailedAfterPassword; the fifth drops the pending login")
  void failures() {
    PendingSecondFactor pending = begin("alice");
    String sessionRef = SessionRef.of(liveId());

    for (int i = 1; i < SecondFactorLogin.MAX_FAILURES; i++) {
      PendingSecondFactor counted = SecondFactorLogin
          .recordFailure(pending, ProofMethod.TOTP, TOTP_INVALID).getOrThrow();
      assertEquals(i, counted.failures());
      assertTrue(counted.isSameLoginAs(pending), "counting keeps the login");
      assertEquals(i, SecondFactorLogin.pending().orElseThrow().failures());
    }
    assertEquals(Optional.of(SecondFactorLogin.TOO_MANY_FAILURES), failureOf(
        SecondFactorLogin.recordFailure(pending, ProofMethod.TOTP, TOTP_INVALID)));
    assertEquals(Optional.empty(), SecondFactorLogin.pending());
    assertEquals(Optional.of(SecondFactorLogin.NOT_PENDING), failureOf(
        SecondFactorLogin.recordFailure(pending, ProofMethod.TOTP, TOTP_INVALID)));

    List<SecondFactorFailedAfterPassword> failed = failedAfterPassword();
    assertEquals(SecondFactorLogin.MAX_FAILURES, failed.size(),
        "every counted failure is audited, the one that drops the login included");
    SecondFactorFailedAfterPassword first = failed.getFirst();
    assertEquals("alice", first.subjectId());
    assertEquals(ProofMethod.TOTP, first.factor());
    assertEquals(TOTP_INVALID, first.failureCode());
    assertEquals(sessionRef, first.sessionRef(), "the session as its reference, never the id");
    failed.forEach(event -> assertEquals(Optional.of(pending.tenant()), audit.tenantOf(event),
        "SC022: published in the audit tenant scope of the account"));
  }

  @Test
  @DisplayName("recordFailure refuses a factor that is no second factor and a code that is no stable code, and counts nothing")
  void recordFailure_validates() {
    PendingSecondFactor pending = begin("alice");

    assertThrows(IllegalArgumentException.class,
        () -> SecondFactorLogin.recordFailure(pending, ProofMethod.PASSWORD, TOTP_INVALID));
    assertThrows(IllegalArgumentException.class,
        () -> SecondFactorLogin.recordFailure(pending, ProofMethod.TOTP, "not a code"));
    assertEquals(0, SecondFactorLogin.pending().orElseThrow().failures());
    assertTrue(failedAfterPassword().isEmpty());
  }

  // ── one login per proof (CWE-287, CWE-367) ──

  @Test
  @DisplayName("CWE-287: a factor verified for alice's login never completes bob's login that replaced it in another tab")
  void complete_withReplacedLogin_bindsNothing() {
    VaadinAuthenticationAssurance.useStore(assurances);
    // tab 1: the attacker's own account, with a factor the attacker holds
    PendingSecondFactor alice = begin("alice");
    // tab 2 of the same session: a stolen password - bob's login replaces alice's
    PendingSecondFactor bob = begin("bob");
    String before = liveId();

    // tab 1: alice's factor was verified against alice's state; it is presented now
    Result<PendingSecondFactor, String> completed =
        SecondFactorLogin.complete(alice, AuthenticationProof.totp(Instant.now()), null);

    assertEquals(Optional.of(SecondFactorLogin.PENDING_MISMATCH), failureOf(completed));
    assertTrue(boundSubject().isEmpty(), "neither bob nor alice may be bound");
    assertEquals(before, liveId(), "nothing rotated");
    assertTrue(rotationAudits(audit).isEmpty());
    assertEquals(Optional.empty(), assurances.find(SessionId.of(SessionRef.of(liveId()))),
        "no proof recorded");
    assertEquals(Optional.empty(), SecondFactorLogin.pending(),
        "the replacing login is dropped as well (fail closed)");
    assertEquals(Optional.of(SecondFactorLogin.NOT_PENDING), failureOf(
        SecondFactorLogin.complete(bob, AuthenticationProof.totp(Instant.now()), null)));
    assertTrue(boundSubject().isEmpty());
  }

  @Test
  @DisplayName("the same account signing in twice still gets a new login id: the older state cannot complete the newer login")
  void complete_withSameAccountReplaced_bindsNothing() {
    PendingSecondFactor first = begin("alice");
    PendingSecondFactor second = begin("alice");

    assertNotEquals(first.loginId(), second.loginId());
    assertFalse(first.isSameLoginAs(second));
    assertEquals(Optional.of(SecondFactorLogin.PENDING_MISMATCH), failureOf(
        SecondFactorLogin.complete(first, AuthenticationProof.totp(Instant.now()), null)));
    assertTrue(boundSubject().isEmpty());
  }

  @Test
  @DisplayName("a forged state with the pending login id but another account is refused")
  void complete_withForgedAccount_bindsNothing() {
    PendingSecondFactor alice = begin("alice");
    PendingSecondFactor forged = new PendingSecondFactor(alice.loginId(), alice.tenant(),
        SubjectId.of("bob"), "bob", alice.factors(), alice.passwordVerifiedAt(),
        alice.expiresAt(), 0);

    assertEquals(Optional.of(SecondFactorLogin.PENDING_MISMATCH), failureOf(
        SecondFactorLogin.complete(forged, AuthenticationProof.totp(Instant.now()), null)));
    assertTrue(boundSubject().isEmpty());
  }

  @Test
  @DisplayName("a failure reported for a replaced login is refused, drops the pending login and audits nothing")
  void recordFailure_withReplacedLogin() {
    PendingSecondFactor alice = begin("alice");
    begin("bob");

    assertEquals(Optional.of(SecondFactorLogin.PENDING_MISMATCH), failureOf(
        SecondFactorLogin.recordFailure(alice, ProofMethod.TOTP, TOTP_INVALID)));
    assertEquals(Optional.empty(), SecondFactorLogin.pending());
    assertTrue(failedAfterPassword().isEmpty());
  }

  // ── stillPending (RF06) ──

  @Test
  @DisplayName("RF06: stillPending answers the live login with its failures and changes nothing")
  void stillPending_live() {
    PendingSecondFactor pending = begin("alice");
    SecondFactorLogin.recordFailure(pending, ProofMethod.TOTP, TOTP_INVALID).getOrThrow();
    int auditedBefore = audit.events().size();

    PendingSecondFactor current = SecondFactorLogin.stillPending(pending).getOrThrow();

    assertTrue(current.isSameLoginAs(pending));
    assertEquals(1, current.failures());
    assertEquals(1, SecondFactorLogin.pending().orElseThrow().failures(), "nothing counted");
    assertEquals(auditedBefore, audit.events().size(), "nothing audited");
    assertTrue(boundSubject().isEmpty(), "nothing bound");
  }

  @Test
  @DisplayName("RF06: stillPending refuses an expired login with not-pending and removes it")
  void stillPending_expired() {
    PendingSecondFactor pending = begin("alice");

    assertEquals(Optional.of(SecondFactorLogin.NOT_PENDING),
        failureOf(SecondFactorLogin.stillPending(pending, pending.expiresAt())));
    assertNull(sessionAttribute(), "an expired state is removed when it is found");
    assertTrue(failedAfterPassword().isEmpty());
  }

  @Test
  @DisplayName("RF06: stillPending refuses a replaced login with pending-mismatch and drops the replacing one, as complete does")
  void stillPending_replaced() {
    PendingSecondFactor alice = begin("alice");
    begin("bob");

    assertEquals(Optional.of(SecondFactorLogin.PENDING_MISMATCH),
        failureOf(SecondFactorLogin.stillPending(alice)));
    assertEquals(Optional.empty(), SecondFactorLogin.pending(), "fail closed");
    assertTrue(failedAfterPassword().isEmpty());
    assertTrue(boundSubject().isEmpty());
  }

  @Test
  @DisplayName("RF06: stillPending without a pending login answers not-pending")
  void stillPending_nothingPending() {
    PendingSecondFactor pending = begin("alice");
    SecondFactorLogin.abandon();

    assertEquals(Optional.of(SecondFactorLogin.NOT_PENDING),
        failureOf(SecondFactorLogin.stillPending(pending)));
  }

  @Test
  @DisplayName("each pending login gets a random login id that toString does not reveal")
  void loginIdIsRandomAndHidden() {
    PendingSecondFactor pending = begin("alice");

    assertTrue(pending.loginId().length() >= 22, pending.loginId());
    assertFalse(pending.toString().contains(pending.loginId()));
    assertTrue(pending.isSameLoginAs(SecondFactorLogin.pending().orElseThrow()));
  }

  // ── fail closed in begin ──

  @Test
  @DisplayName("a token credential that cannot be removed refuses the login: nothing is pending")
  void begin_withUnclearableToken_refuses() {
    TokenCredentialStore real = tokens();
    TokenCredential token = new BearerToken("backend-token-2");
    real.bind(token);
    // the real store, behind a JDK proxy whose clear() fails
    TokenCredentialStore failingClear = (TokenCredentialStore) Proxy.newProxyInstance(
        TokenCredentialStore.class.getClassLoader(), new Class<?>[]{TokenCredentialStore.class},
        (proxy, method, args) -> {
          if ("clear".equals(method.getName())) {
            throw new IllegalStateException("store unavailable");
          }
          try {
            return method.invoke(real, args);
          } catch (InvocationTargetException e) {
            throw e.getCause();
          }
        });
    JCustosServiceResolver.setTokenCredentialStore(failingClear);
    bind("alice");

    Result<PendingSecondFactor, String> begun =
        SecondFactorLogin.begin("alice", KEY_AND_TOTP, SecondFactorLogin.DEFAULT_TIMEOUT);

    assertEquals(Optional.of(SecondFactorLogin.CREDENTIAL_NOT_CLEARED), failureOf(begun));
    assertEquals(Optional.empty(), SecondFactorLogin.pending());
    assertNull(sessionAttribute());
  }

  @Test
  @DisplayName("CWE-532: toString names neither the account nor the user name")
  void toStringHidesTheAccount() {
    PendingSecondFactor pending = begin("alice@example.org");

    assertFalse(pending.toString().contains("alice"), pending.toString());
    assertTrue(pending.toString().contains("SECURITY_KEY"));
  }

  @Test
  @DisplayName("the record refuses an expiry before the password and negative failures")
  void recordValidates() {
    Instant now = Instant.now();
    assertThrows(IllegalArgumentException.class, () -> new PendingSecondFactor("id-1",
        TenantId.DEFAULT, SubjectId.of("a"), "a", KEY_AND_TOTP, now, now, 0));
    assertThrows(IllegalArgumentException.class, () -> new PendingSecondFactor("id-1",
        TenantId.DEFAULT, SubjectId.of("a"), "a", KEY_AND_TOTP, now, now.plusSeconds(1), -1));
    assertThrows(IllegalArgumentException.class, () -> new PendingSecondFactor(" ",
        TenantId.DEFAULT, SubjectId.of("a"), "a", KEY_AND_TOTP, now, now.plusSeconds(1), 0));
    PendingSecondFactor pending = new PendingSecondFactor("id-1", TenantId.DEFAULT,
        SubjectId.of("a"), "a", Set.of(ProofMethod.TOTP), now, now.plusSeconds(1), 0);
    assertTrue(pending.offers(ProofMethod.TOTP));
    assertFalse(pending.offers(ProofMethod.SECURITY_KEY));
    assertFalse(pending.isExpiredAt(now));
    assertTrue(pending.isExpiredAt(now.plusSeconds(1)));
  }

  // ── serialisation of the session (SC184, decision SC184-D1) ──

  @Test
  @DisplayName("SC184: a pending login with a token credential serialises without the token, and the read-back state is dropped")
  void serializedPendingLogin_withToken_carriesNoTokenAndIsDropped() throws Exception {
    String rawToken = "sc184-synthetic-backend-token";
    tokens().bind(new BearerToken(rawToken));
    PendingSecondFactor pending = begin("alice");

    byte[] bytes = serialize(sessionAttribute());

    assertFalse(contains(bytes, rawToken), "the raw token must not enter the session stream");
    assertFalse(contains(bytes, BearerToken.class.getName()),
        "no token credential object may be written");
    putBack(deserialize(bytes));
    assertEquals(Optional.empty(), SecondFactorLogin.pending(),
        "a pending login read back from a serialised session is dropped (fail closed)");
    assertNull(sessionAttribute(), "the dropped state is removed from the session");
    assertEquals(Optional.of(SecondFactorLogin.NOT_PENDING), failureOf(SecondFactorLogin.complete(
        pending, AuthenticationProof.totp(Instant.now()), null)));
    assertTrue(boundSubject().isEmpty(), "nothing is bound from a deserialised state");
    assertEquals(Optional.empty(), tokens().current());
  }

  @Test
  @DisplayName("SC184: a serialisable subject object does not enter the session stream either")
  void serializedPendingLogin_withSerializableSubject_carriesNoSubject() throws Exception {
    begin("alice");
    assertTrue(SecondFactorLogin.pending().isPresent());

    Object readBack = deserialize(serialize(sessionAttribute()));

    // the String subject is serialisable, so only the transient modifier keeps it out
    Field subject = readBack.getClass().getDeclaredField("subject");
    subject.setAccessible(true);
    assertNull(subject.get(readBack), "the subject object must not enter the session stream");
    putBack(readBack);
    assertEquals(Optional.empty(), SecondFactorLogin.pending());
    assertNull(sessionAttribute());
  }

  private static byte[] serialize(Object value) throws IOException {
    ByteArrayOutputStream buffer = new ByteArrayOutputStream();
    try (ObjectOutputStream out = new ObjectOutputStream(buffer)) {
      out.writeObject(value);
    }
    return buffer.toByteArray();
  }

  private static Object deserialize(byte[] bytes) throws IOException, ClassNotFoundException {
    try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes))) {
      return in.readObject();
    }
  }

  private static boolean contains(byte[] haystack, String needle) {
    return new String(haystack, StandardCharsets.ISO_8859_1).contains(needle);
  }

  private static void putBack(Object value) {
    VaadinSession session = VaadinSession.getCurrent();
    session.lock();
    try {
      session.setAttribute(SecondFactorLogin.SESSION_ATTRIBUTE, value);
    } finally {
      session.unlock();
    }
  }

  /** A state no session holds - for calls that must find nothing pending. */
  private static PendingSecondFactor stateOf(String subject) {
    Instant now = Instant.now();
    return new PendingSecondFactor("never-issued", TenantId.DEFAULT, SubjectId.of(subject),
        subject, KEY_AND_TOTP, now, now.plus(SecondFactorLogin.DEFAULT_TIMEOUT), 0);
  }

  private List<SecondFactorFailedAfterPassword> failedAfterPassword() {
    return audit.events().stream().filter(SecondFactorFailedAfterPassword.class::isInstance)
        .map(SecondFactorFailedAfterPassword.class::cast).toList();
  }

  private static Object sessionAttribute() {
    VaadinSession session = VaadinSession.getCurrent();
    session.lock();
    try {
      return session.getAttribute(SecondFactorLogin.SESSION_ATTRIBUTE);
    } finally {
      session.unlock();
    }
  }

  private static <T> Optional<String> failureOf(Result<T, String> result) {
    return result.fold(ignored -> Optional.empty(), Optional::of);
  }
}
