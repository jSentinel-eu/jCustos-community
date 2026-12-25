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

import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionCheck;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.JCustosVersionStatus;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.BOB;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.CAROL;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.EDITOR;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.attempt;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.secret;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.session;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC002 (CWE-613, CWE-668): one {@link TotpAdministration} and one {@link TotpEnrolmentService}
 * serve every tenant; the change listener learns the tenant of the account, so that the reset of
 * bob@beta ends the sessions of bob@beta and not those of bob in the default tenant. Real
 * services over {@link TotpFixture}; the listener is the shipped
 * {@link RevokingCredentialChangeListener} with {@code failClosed()} and no builder tenant.
 */
@DisplayName("SC002: TOTP reset and removal tell the listener the tenant of the account")
class TotpChangeTenantTest {

  static final TenantId BETA = TenantId.of("beta");
  static final JCustosVersionKey BETA_BOB = new JCustosVersionKey(BETA, BOB);
  static final JCustosVersionKey DEFAULT_BOB = new JCustosVersionKey(TenantId.DEFAULT, BOB);

  private final TotpFixture f = new TotpFixture();
  private final InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
  private final JCustosVersionCheck check = new JCustosVersionCheck(versions);
  private final RevokingCredentialChangeListener listener = RevokingCredentialChangeListener
      .builder().versionStore(versions).failClosed().build();
  private final TotpEnrolmentService enrolment = f.enrolment().withChangeListener(listener);

  TotpChangeTenantTest() {
    f.roles.setRoles(new RoleAssignmentKey(BETA, BOB), Set.of(EDITOR));
    f.roles.setRoles(new RoleAssignmentKey(BETA, CAROL), Set.of(EDITOR));
  }

  private void prove(SubjectId subject, AuthenticationProof proof) {
    assertTrue(f.stepUp.recordProof(session(subject), BETA, subject, proof).isSuccess());
  }

  /** Enrols bob@beta with a fresh password and the current code. */
  private void enrolBobInBeta() {
    prove(BOB, AuthenticationProof.password(f.kit.clock.instant()));
    TotpEnrolment started = enrolment.start(BETA, BOB, session(BOB), "bob@example.org")
        .getOrThrow();
    TotpFixture.App app = new TotpFixture.App(started);
    enrolment.confirm(BETA, BOB, attempt(BOB), started.enrolmentToken(),
        secret(app.codeAt(f.kit.clock.instant()))).getOrThrow();
    started.destroy();
    assertTrue(f.credentials.find(BETA, BOB).isPresent());
  }

  @Test
  @DisplayName("an administrator of beta resets bob@beta: version(beta,bob) rises, bob of the "
      + "default tenant keeps his session")
  void reset_raisesTheVersionOfTheResetTenant() {
    enrolBobInBeta();
    JCustosVersion betaSnapshot = versions.current(BETA_BOB);
    JCustosVersion defaultSnapshot = versions.current(DEFAULT_BOB);
    prove(CAROL, AuthenticationProof.totp(f.kit.clock.instant()));
    TotpAdministration shared = f.administration().withChangeListener(listener);

    TotpResetOutcome outcome = shared.reset(BETA, BOB,
        new TotpAdminAction(BETA, CAROL, "phone lost", session(CAROL))).getOrThrow();

    assertTrue(outcome.credentialRemoved());
    assertEquals(new JCustosVersion(1), versions.current(BETA_BOB));
    assertEquals(new JCustosVersion(0), versions.current(DEFAULT_BOB));
    assertInstanceOf(JCustosVersionStatus.Drifted.class, check.check(BETA_BOB, betaSnapshot),
        "the attacker's session of bob@beta ends");
    assertInstanceOf(JCustosVersionStatus.Current.class,
        check.check(DEFAULT_BOB, defaultSnapshot), "bob of the default tenant is not signed out");
  }

  @Test
  @DisplayName("bob@beta removes TOTP himself: version(beta,bob) rises")
  void ownerRemoval_raisesTheVersionOfTheTenant() {
    enrolBobInBeta();
    f.advance(Duration.ofMinutes(1));
    prove(BOB, AuthenticationProof.totp(f.kit.clock.instant()));

    assertTrue(enrolment.remove(BETA, BOB, session(BOB)).getOrThrow());

    assertEquals(new JCustosVersion(1), versions.current(BETA_BOB));
    assertEquals(new JCustosVersion(0), versions.current(DEFAULT_BOB));
  }

  @Test
  @DisplayName("the tenant-aware user-name resolver and the listener see beta")
  void resolverAndListener_seeTheTenant() {
    enrolBobInBeta();
    prove(CAROL, AuthenticationProof.totp(f.kit.clock.instant()));
    List<String> told = new ArrayList<>();
    TotpAdministration shared = f.administration()
        .withUsernameResolver((TenantId tenant, SubjectId subject) ->
            subject.value() + "@" + tenant.value())
        .withChangeListener(new CredentialChangeListener() {
          @Override
          public void credentialChanged(String username, Cause cause, Instant at) {
            told.add("-:" + username);
          }

          @Override
          public void credentialChanged(TenantId tenant, String username, Cause cause,
                                        Instant at) {
            told.add(tenant.value() + ":" + username + ":" + cause);
          }
        });

    shared.reset(BETA, BOB, new TotpAdminAction(BETA, CAROL, "phone lost", session(CAROL)))
        .getOrThrow();

    assertEquals(List.of("beta:bob@beta:" + CredentialChangeListener.Cause.TOTP_RESET), told);
  }
}
