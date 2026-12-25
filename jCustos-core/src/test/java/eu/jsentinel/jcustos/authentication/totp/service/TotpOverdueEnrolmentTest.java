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
import eu.jsentinel.jcustos.audit.TotpEnrolmentRejected;
import eu.jsentinel.jcustos.authorization.api.roles.NoopRoleHierarchy;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.account.DefaultSecurityKeyAccountService;
import eu.jsentinel.jcustos.credential.webauthn.account.SecurityKeyAccountService;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemorySecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountState;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.ALICE;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.BOB;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.RP_ID;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.TENANT;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.session;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC004 (CWE-287, CWE-841): with the status of the security-key accounts the TOTP enrolment
 * refuses a first enrolment - the one the password opens - after the enrolment period of a
 * required rule (or without a recorded one), and audits it as {@code ENROLMENT_OVERDUE}. Real
 * stores, the real account service; a JDK proxy only for a status source that fails.
 */
@DisplayName("SC004 - TOTP first enrolment after the enrolment period")
class TotpOverdueEnrolmentTest {

  private final TotpFixture f = new TotpFixture();
  private final InMemorySecurityKeyAccountStateStore states =
      new InMemorySecurityKeyAccountStateStore();
  private final DefaultSecurityKeyAccountService accounts = new DefaultSecurityKeyAccountService(
      f.keys, states, f.evaluator, f.roles, f.stepUp, RP_ID)
      .withHierarchy(NoopRoleHierarchy.INSTANCE)
      .withClock(f.kit.clock)
      .withAudit(f.kit.audit);

  /** BOB holds FINANCE: a second factor is required, TOTP accepted. */
  private void period(SubjectId subject, Instant since, Instant deadline) {
    SecurityKeyAccountState created = states.createIfAbsent(SecurityKeyAccountState.initial(
        TENANT, subject, RP_ID, UserHandle.random(new SecureRandom()))).getOrThrow();
    assertTrue(states.update(created, created.withRequirement(since, deadline)).isSuccess());
  }

  private Result<TotpEnrolment, TotpEnrolmentError> start(TotpEnrolmentService service,
                                                          SubjectId subject) {
    return service.start(TENANT, subject, session(subject), subject.value() + "@example.org");
  }

  private List<TotpEnrolmentRejected.Reason> rejections() {
    return f.events(TotpEnrolmentRejected.class).stream().map(TotpEnrolmentRejected::reason)
        .toList();
  }

  @Test
  @DisplayName("period ended 30 days ago, password only: refused, audited as ENROLMENT_OVERDUE")
  void overdue_passwordOnly_isRefused() {
    Instant now = f.kit.clock.instant();
    period(BOB, now.minus(Duration.ofDays(37)), now.minus(Duration.ofDays(30)));
    f.freshPassword(BOB);

    assertInstanceOf(TotpEnrolmentError.NotAllowedForAccount.class,
        TotpFixture.error(start(f.enrolment().withEnrolmentStatus(accounts), BOB)));
    assertEquals(List.of(TotpEnrolmentRejected.Reason.ENROLMENT_OVERDUE), rejections());
  }

  @Test
  @DisplayName("no deadline recorded: refused as well (fail closed)")
  void noDeadline_isRefused() {
    f.freshPassword(BOB);

    assertInstanceOf(TotpEnrolmentError.NotAllowedForAccount.class,
        TotpFixture.error(start(f.enrolment().withEnrolmentStatus(accounts), BOB)));
    assertEquals(List.of(TotpEnrolmentRejected.Reason.ENROLMENT_OVERDUE), rejections());
  }

  @Test
  @DisplayName("control: during the period the password opens the first enrolment")
  void pending_isOpened() {
    Instant now = f.kit.clock.instant();
    period(BOB, now.minus(Duration.ofDays(1)), now.plus(Duration.ofDays(6)));
    f.freshPassword(BOB);

    assertTrue(start(f.enrolment().withEnrolmentStatus(accounts), BOB).isSuccess());
  }

  @Test
  @DisplayName("control: an account without a requirement enrols with the password")
  void optionalRule_isOpened() {
    f.freshPassword(ALICE);

    assertTrue(start(f.enrolment().withEnrolmentStatus(accounts), ALICE).isSuccess());
  }

  @Test
  @DisplayName("without a status source the deadline is not checked (documented default)")
  void withoutStatusSource_isOpened() {
    Instant now = f.kit.clock.instant();
    period(BOB, now.minus(Duration.ofDays(37)), now.minus(Duration.ofDays(30)));
    f.freshPassword(BOB);

    assertTrue(start(f.enrolment(), BOB).isSuccess());
  }

  @Test
  @DisplayName("a status source that fails: unavailable, nothing issued (fail closed)")
  void failingStatusSource_isUnavailable() {
    SecurityKeyAccountService broken = (SecurityKeyAccountService) Proxy.newProxyInstance(
        SecurityKeyAccountService.class.getClassLoader(),
        new Class<?>[] {SecurityKeyAccountService.class},
        (proxy, method, args) -> {
          throw new IllegalStateException("store down");
        });
    f.freshPassword(BOB);

    assertInstanceOf(TotpEnrolmentError.Unavailable.class,
        TotpFixture.error(start(f.enrolment().withEnrolmentStatus(broken), BOB)));
  }
}
