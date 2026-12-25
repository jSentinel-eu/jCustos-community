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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.totp.TotpParameters;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.ADMIN;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.ALICE;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.EDITOR;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.attempt;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.error;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.secret;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC008 (CWE-307, CWE-639): one {@link TotpVerificationService} with one set of sign-in paths
 * serves two tenants in which the same subject id exists. The TOTP counter of an account is its
 * own: a success of {@code alice@evil} does not clear the failures of {@code alice@acme}, and
 * failures of {@code admin@evil} do not lock {@code admin@acme}. Real enrolment and verification
 * services, real cipher and stores (TotpFixture); every attempt from a fresh address.
 */
@DisplayName("SC008: the TOTP counter is kept per tenant")
class TotpTenantIsolationTest {

  private static final TenantId ACME = TenantId.ofExternal("acme");
  private static final TenantId EVIL = TenantId.ofExternal("evil");

  private final TotpFixture f = new TotpFixture();
  private final TotpEnrolmentService enrolment = f.enrolment();
  private final TotpVerificationService verification = f.verification();
  private final Map<String, TotpFixture.App> apps = new HashMap<>();
  private int addresses;

  TotpTenantIsolationTest() {
    for (TenantId tenant : Set.of(ACME, EVIL)) {
      for (SubjectId subject : Set.of(ALICE, ADMIN)) {
        f.roles.setRoles(new RoleAssignmentKey(tenant, subject), Set.of(EDITOR));
        enrol(tenant, subject);
      }
    }
    f.nextStep();
  }

  private void enrol(TenantId tenant, SubjectId subject) {
    SessionId session = SessionId.of(SessionRef.of("session-of-" + subject.value() + "@"
        + tenant.value()));
    assertTrue(f.stepUp.recordProof(session, tenant, subject,
        AuthenticationProof.password(f.kit.clock.instant())).isSuccess());
    TotpEnrolment started = enrolment.start(tenant, subject, session,
        subject.value() + "@example.org").getOrThrow();
    TotpFixture.App app = new TotpFixture.App(started);
    enrolment.confirm(tenant, subject, attempt(subject), started.enrolmentToken(),
        secret(app.codeAt(f.kit.clock.instant()))).getOrThrow();
    started.destroy();
    apps.put(tenant.value() + "/" + subject.value(), app);
  }

  private TotpFixture.App app(TenantId tenant, SubjectId subject) {
    return apps.get(tenant.value() + "/" + subject.value());
  }

  private LoginAttemptContext from(SubjectId subject, String address) {
    return new LoginAttemptContext(subject.value(), address, "sid-" + subject.value(),
        f.kit.clock.instant());
  }

  private LoginAttemptContext fresh(SubjectId subject) {
    addresses++;
    return from(subject, "198.51." + (addresses / 250) + "." + (addresses % 250 + 1));
  }

  /** A code the app does not show in the step before, at, or after now. */
  private String wrongCode(TotpFixture.App app) {
    long step = app.stepAt(f.kit.clock.instant());
    Set<String> valid = Set.of(app.codeFor(step - 1), app.codeFor(step), app.codeFor(step + 1));
    for (int candidate = 0; ; candidate++) {
      String code = String.format(Locale.ROOT, "%06d", candidate * 7919 % 1_000_000);
      if (!valid.contains(code)) {
        return code;
      }
    }
  }

  private Result<TotpVerification, TotpVerificationError> wrong(TenantId tenant,
                                                               SubjectId subject,
                                                               LoginAttemptContext attempt) {
    return verification.verifySecondFactor(tenant, subject, attempt,
        secret(wrongCode(app(tenant, subject))));
  }

  private Result<TotpVerification, TotpVerificationError> right(TenantId tenant,
                                                               SubjectId subject,
                                                               LoginAttemptContext attempt) {
    return verification.verifySecondFactor(tenant, subject, attempt,
        secret(app(tenant, subject).codeAt(f.kit.clock.instant())));
  }

  @Test
  @DisplayName("a success of alice@evil does not reset the counter of alice@acme")
  void successInOtherTenantDoesNotReset() {
    TotpVerificationError sixth = null;
    int tried = 0;
    for (int round = 0; round < 3 && sixth == null; round++) {
      for (int i = 0; i < 4; i++) {
        tried++;
        Result<TotpVerification, TotpVerificationError> result = wrong(ACME, ALICE, fresh(ALICE));
        if (tried == 6) {
          sixth = error(result);
          break;
        }
        assertInstanceOf(TotpVerificationError.Rejected.class, error(result), "try " + tried);
      }
      assertTrue(right(EVIL, ALICE, fresh(ALICE)).isSuccess(), "alice@evil signs in");
      f.advance(TotpParameters.DEFAULT_PERIOD);
    }
    assertInstanceOf(TotpVerificationError.Throttled.class, sixth,
        "the sixth wrong code of alice@acme must be throttled");
  }

  @Test
  @DisplayName("five failures of admin@evil leave admin@acme signing in; the lockout query is "
      + "per tenant")
  void failuresInOtherTenantDoNotLock() {
    for (int i = 0; i < 5; i++) {
      assertInstanceOf(TotpVerificationError.Rejected.class,
          error(wrong(EVIL, ADMIN, from(ADMIN, "192.0.2.66"))));
    }
    LoginAttemptContext rightful = from(ADMIN, "192.0.2.50");
    assertTrue(right(ACME, ADMIN, rightful).isSuccess(), "admin@acme is not locked");

    assertTrue(verification.lockout(ACME, from(ADMIN, "192.0.2.66")).getOrThrow().isEmpty());
    assertTrue(verification.lockout(EVIL, from(ADMIN, "192.0.2.66")).getOrThrow().isPresent());
    assertInstanceOf(TotpVerificationError.Throttled.class,
        error(right(EVIL, ADMIN, from(ADMIN, "192.0.2.51"))), "admin@evil stays locked");
  }

  @Test
  @DisplayName("control, one tenant: five wrong codes, the sixth attempt is throttled")
  void singleTenantStillLocks() {
    for (int i = 0; i < 5; i++) {
      assertInstanceOf(TotpVerificationError.Rejected.class,
          error(wrong(ACME, ALICE, fresh(ALICE))));
    }
    assertInstanceOf(TotpVerificationError.Throttled.class,
        error(right(ACME, ALICE, fresh(ALICE))));
  }

  @Test
  @DisplayName("a context in another tenant than the account is refused as Unavailable")
  void mismatchingContextIsUnavailable() {
    LoginAttemptContext inEvil = fresh(ALICE).withTenant(EVIL);
    assertInstanceOf(TotpVerificationError.Unavailable.class,
        error(right(ACME, ALICE, inEvil)));
    assertInstanceOf(TotpVerificationError.Unavailable.class,
        error(verification.lockout(ACME, inEvil)));
  }
}
