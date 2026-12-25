/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */
package eu.jsentinel.jcustos.authentication.totp.service;

import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.audit.TotpReset;
import eu.jsentinel.jcustos.authentication.InMemoryRefreshTokenStore;
import eu.jsentinel.jcustos.authentication.TokenService;
import eu.jsentinel.jcustos.authentication.TokenService.TokenPair;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.StepUpCheck;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.StepUpService;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Duration;
import java.util.UUID;

import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.ADMIN;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.ALICE;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.TENANT;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.attempt;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.error;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.secret;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.session;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC009 (CWE-613, CWE-636): the administrative reset of a TOTP credential - the answer to a leaked
 * secret - ends the sessions, the refresh tokens and the step-up assurances of the account, and
 * never reports a success it did not achieve. Real services over {@link TotpFixture}, the shipped
 * {@link RevokingCredentialChangeListener} with {@code failClosed()}, {@link TokenService} over
 * {@link InMemoryRefreshTokenStore}; the failing collaborators are an anonymous version store and
 * a JDK dynamic proxy over the real step-up service. No mocks.
 */
@DisplayName("SC009: the TOTP reset revokes the attacker's sessions, tokens and assurances")
class TotpAdministrationRevocationTest {

  private static final SessionId ATTACKER = SessionId.of(
      SessionRef.of("rest-session-attacker"));
  private static final StepUpRequirement SECOND_FACTOR =
      StepUpRequirement.secondFactor(Duration.ofMinutes(5));

  private final TotpFixture f = new TotpFixture();
  private final TokenService tokens = new TokenService(new InMemoryRefreshTokenStore(),
      new Sha256TokenHasher(), f.kit.audit, TENANT, f.kit.clock,
      () -> UUID.randomUUID().toString(), Duration.ofMinutes(15), Duration.ofDays(30));
  private final RevokingCredentialChangeListener working = RevokingCredentialChangeListener
      .builder().versionStore(f.versions).refreshTokens(tokens).failClosed().build();
  private TokenPair pair;
  private String pendingKey;

  @BeforeEach
  void aliceIsEnrolledAndTheAttackerSignedIn() {
    TotpEnrolmentService enrolment = f.enrolment();
    f.freshPassword(ALICE);
    TotpEnrolment started = enrolment.start(TENANT, ALICE, session(ALICE), "alice@example.org")
        .getOrThrow();
    enrolment.confirm(TENANT, ALICE, attempt(ALICE), started.enrolmentToken(),
        secret(new TotpFixture.App(started).codeAt(f.kit.clock.instant()))).getOrThrow();
    // an open replacement
    f.nextStep();
    f.freshTotpProof(ALICE);
    enrolment.start(TENANT, ALICE, session(ALICE), "alice@example.org").getOrThrow();
    pendingKey = f.enrolments.openFor(TotpServiceSupport.ownerOf(TENANT, ALICE),
        TokenPurpose.TOTP_ENROLMENT, f.kit.clock.instant()).getFirst().lookupKey();
    // the attacker signed in with the password and the leaked secret
    assertTrue(f.stepUp.recordProof(ATTACKER, TENANT, ALICE,
        AuthenticationProof.password(f.kit.clock.instant())).isSuccess());
    assertTrue(f.stepUp.recordProof(ATTACKER, TENANT, ALICE,
        AuthenticationProof.totp(f.kit.clock.instant())).isSuccess());
    pair = tokens.issue(ALICE);
    f.freshTotpProof(ADMIN);
  }

  private static TotpAdminAction action() {
    return new TotpAdminAction(TENANT, ADMIN, "secret leaked", session(ADMIN));
  }

  private TotpAdministration bare() {
    return new TotpAdministration(f.credentials, f.enrolments, f.stepUp)
        .withClock(f.kit.clock).withAudit(f.kit.audit);
  }

  private JCustosVersion aliceVersion() {
    return f.versions.current(new JCustosVersionKey(TENANT, ALICE));
  }

  private boolean pendingIsOpen() {
    return !f.enrolments.openFor(TotpServiceSupport.ownerOf(TENANT, ALICE),
        TokenPurpose.TOTP_ENROLMENT, f.kit.clock.instant()).isEmpty();
  }

  /** A version store whose increment fails, as a store that is down. */
  private static JCustosVersionStore failingVersions() {
    return new JCustosVersionStore() {
      @Override
      public JCustosVersion current(JCustosVersionKey key) {
        return new JCustosVersion(0);
      }

      @Override
      public JCustosVersion increment(JCustosVersionKey key) {
        throw new IllegalStateException("store down");
      }

      @Override
      public void reset(JCustosVersionKey key) {
        throw new IllegalStateException("store down");
      }
    };
  }

  /** The real step-up service, except that removing assurances fails. */
  private StepUpService assuranceRemovalFails() {
    return (StepUpService) Proxy.newProxyInstance(StepUpService.class.getClassLoader(),
        new Class<?>[]{StepUpService.class}, (proxy, method, args) -> {
          if (method.getName().equals("removeAllFor")) {
            throw new IllegalStateException("assurance store down");
          }
          try {
            return method.invoke(f.stepUp, args);
          } catch (InvocationTargetException failure) {
            throw failure.getCause();
          }
        });
  }

  @Test
  @DisplayName("without a change listener the reset is refused and changes nothing")
  void resetWithoutListener_isRefusedAndChangesNothing() {
    TotpAdministration administration = bare();
    assertFalse(administration.revokesSessions());

    assertInstanceOf(TotpAdministrationError.Unavailable.class,
        error(administration.reset(TENANT, ALICE, action())));

    assertTrue(f.credentials.find(TENANT, ALICE).isPresent());
    assertTrue(pendingIsOpen(), "the pending enrolment is not retired");
    assertTrue(f.events(TotpReset.class).isEmpty());
    assertTrue(tokens.rotate(pair.refreshToken()).isPresent());
  }

  @Test
  @DisplayName("a subject without a user name is refused before anything changes")
  void resetWithBlankUsername_isRefused() {
    TotpAdministration administration = bare().withChangeListener(working)
        .withUsernameResolver((SubjectId subject) -> " ");
    assertTrue(administration.revokesSessions());

    assertInstanceOf(TotpAdministrationError.Unavailable.class,
        error(administration.reset(TENANT, ALICE, action())));

    assertTrue(f.credentials.find(TENANT, ALICE).isPresent());
    assertEquals(new JCustosVersion(0), aliceVersion());
  }

  @Test
  @DisplayName("a fail-closed listener that cannot revoke makes the reset unavailable, not a "
      + "success; a repeat with a working listener completes the revocation (SC009-D1)")
  void failClosedListenerFailure_isNotASuccess() {
    TotpAdministration failing = bare().withChangeListener(RevokingCredentialChangeListener
        .builder().versionStore(failingVersions()).failClosed().build());

    assertInstanceOf(TotpAdministrationError.Unavailable.class,
        error(failing.reset(TENANT, ALICE, action())));

    assertTrue(f.credentials.find(TENANT, ALICE).isEmpty(), "the credential stays removed");
    assertEquals(1, f.events(TotpReset.class).size(), "the removal is traceable");
    assertTrue(f.assurances.find(ATTACKER).isPresent(), "nothing was revoked yet");

    // the repeat: nothing left to remove, but the revocation is completed
    TotpAdministration repaired = bare().withChangeListener(working);
    assertInstanceOf(TotpAdministrationError.NotEnrolled.class,
        error(repaired.reset(TENANT, ALICE, action())));
    assertEquals(new JCustosVersion(1), aliceVersion());
    assertTrue(tokens.rotate(pair.refreshToken()).isEmpty());
    assertTrue(f.assurances.find(ATTACKER).isEmpty());
    assertEquals(2, f.events(TotpReset.class).size());
  }

  @Test
  @DisplayName("a listener that throws on its own is not swallowed either")
  void throwingListener_isNotASuccess() {
    TotpAdministration administration = bare().withChangeListener(
        (CredentialChangeListener) (username, cause, at) -> {
          throw new IllegalStateException("listener down");
        });

    assertInstanceOf(TotpAdministrationError.Unavailable.class,
        error(administration.reset(TENANT, ALICE, action())));
    assertTrue(f.credentials.find(TENANT, ALICE).isEmpty());
  }

  @Test
  @DisplayName("assurances that cannot be removed make the reset unavailable")
  void assuranceRemovalFailure_isNotASuccess() {
    TotpAdministration administration = new TotpAdministration(f.credentials, f.enrolments,
        assuranceRemovalFails()).withClock(f.kit.clock).withAudit(f.kit.audit)
        .withChangeListener(working);

    assertInstanceOf(TotpAdministrationError.Unavailable.class,
        error(administration.reset(TENANT, ALICE, action())));

    assertEquals(new JCustosVersion(1), aliceVersion(), "the sessions are revoked");
    assertTrue(f.assurances.find(ATTACKER).isPresent());
  }

  @Test
  @DisplayName("with a working fail-closed listener the reset ends version, refresh token and "
      + "step-up of the attacker")
  void workingListener_endsEverything() {
    assertInstanceOf(StepUpCheck.Satisfied.class,
        f.stepUp.check(ATTACKER, TENANT, ALICE, SECOND_FACTOR), "before the reset");
    TotpAdministration administration = bare().withChangeListener(working);

    TotpResetOutcome outcome = administration.reset(TENANT, ALICE, action()).getOrThrow();

    assertTrue(outcome.credentialRemoved());
    assertEquals(1, outcome.enrolmentsRetired());
    assertFalse(pendingIsOpen());
    assertTrue(f.enrolments.find(TokenPurpose.TOTP_ENROLMENT, pendingKey).isPresent());
    assertEquals(new JCustosVersion(1), aliceVersion());
    assertTrue(tokens.rotate(pair.refreshToken()).isEmpty(), "the refresh token is dead");
    assertTrue(f.assurances.find(ATTACKER).isEmpty(), "the attacker's assurance is gone");
    assertInstanceOf(StepUpCheck.Required.class,
        f.stepUp.check(ATTACKER, TENANT, ALICE, SECOND_FACTOR));
  }

  @Test
  @DisplayName("SC009-D2: the holder's removal with a listener that cannot revoke is unavailable, "
      + "the credential stays removed")
  void holderRemoval_failedRevocationIsNotASuccess() {
    TotpEnrolmentService failing = f.enrolment().withChangeListener(
        RevokingCredentialChangeListener.builder().versionStore(failingVersions()).failClosed()
            .build());
    f.advance(Duration.ofMinutes(1));
    f.freshTotpProof(ALICE);

    assertInstanceOf(TotpEnrolmentError.Unavailable.class,
        error(failing.remove(TENANT, ALICE, session(ALICE))));
    assertTrue(f.credentials.find(TENANT, ALICE).isEmpty());
  }

  @Test
  @DisplayName("SC009-D2: the holder's removal with a working listener succeeds and raises the "
      + "version")
  void holderRemoval_workingListener() {
    TotpEnrolmentService listening = f.enrolment().withChangeListener(working);
    f.advance(Duration.ofMinutes(1));
    f.freshTotpProof(ALICE);

    assertTrue(listening.remove(TENANT, ALICE, session(ALICE)).getOrThrow());
    assertEquals(new JCustosVersion(1), aliceVersion());
    assertTrue(tokens.rotate(pair.refreshToken()).isEmpty());
  }
}
