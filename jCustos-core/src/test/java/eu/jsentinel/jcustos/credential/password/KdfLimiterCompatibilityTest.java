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
package eu.jsentinel.jcustos.credential.password;

import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.credential.PublicFailureType;
import eu.jsentinel.jcustos.credential.password.limiter.KdfBudgetReport;
import eu.jsentinel.jcustos.credential.password.limiter.KdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.limiter.KdfResourceBudget;
import eu.jsentinel.jcustos.credential.password.limiter.NoLimitKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.limiter.SemaphoreKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2Defaults;
import eu.jsentinel.jcustos.credential.password.provider.ResourceEstimate;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB21: a {@link KdfExecutionLimiter} written before 00.84.30 implements
 * only {@link KdfExecutionLimiter#acquire()}. The pipeline now acquires
 * through {@link KdfExecutionLimiter#acquire(ResourceEstimate)}; the default
 * method keeps such a limiter working unchanged.
 */
class KdfLimiterCompatibilityTest {

  private static final char[] PASSWORD = "compat-password-1".toCharArray();

  @Test
  @DisplayName("SB21: a limiter that only implements acquire() works through the default method")
  void legacyLimiterWorksThroughDefaultMethod() {
    AtomicInteger acquired = new AtomicInteger();
    AtomicInteger released = new AtomicInteger();
    KdfExecutionLimiter legacy = new KdfExecutionLimiter() {
      @Override
      public Optional<Lease> acquire() {
        acquired.incrementAndGet();
        return Optional.of(released::incrementAndGet);
      }
    };
    PasswordHashingService service = PasswordHashingServices.defaults(
        Pbkdf2Defaults.referencePolicy(), legacy);

    String hash = service.hash(PASSWORD.clone()).encodedHash();
    assertInstanceOf(CredentialVerificationResult.Verified.class,
        service.verify(PASSWORD.clone(), hash));
    CredentialVerificationResult.Failed wrong = assertInstanceOf(
        CredentialVerificationResult.Failed.class, service.verify("wrong".toCharArray(), hash));
    assertEquals(PublicFailureType.INVALID_CREDENTIALS, wrong.publicFailureType());
    CredentialVerificationResult.Failed nobody = assertInstanceOf(
        CredentialVerificationResult.Failed.class, service.verifyAgainstNothing(PASSWORD.clone()));
    assertEquals(InternalAuditEventType.VERIFICATION_DUMMY_PATH, nobody.internalAuditEventType());

    assertEquals(4, acquired.get(), "every KDF call went through the legacy acquire()");
    assertEquals(4, released.get(), "every lease was closed");
  }

  @Test
  @DisplayName("SB21: a legacy limiter that refuses still sheds, as JS-SEC-126 classifies it")
  void legacyLimiterRefusalStillSheds() {
    KdfExecutionLimiter refusing = new KdfExecutionLimiter() {
      @Override
      public Optional<Lease> acquire() {
        return Optional.empty();
      }
    };
    PasswordHashingService service = PasswordHashingServices.defaults(
        Pbkdf2Defaults.referencePolicy(), refusing);
    CredentialVerificationResult.Failed shed = assertInstanceOf(
        CredentialVerificationResult.Failed.class, service.verifyAgainstNothing(PASSWORD.clone()));
    assertEquals(PublicFailureType.TEMPORARILY_UNAVAILABLE, shed.publicFailureType());
    assertEquals(InternalAuditEventType.VERIFICATION_REJECTED_KDF_LIMIT,
        shed.internalAuditEventType());
  }

  @Test
  @DisplayName("SB21: the PBKDF2 pipeline reports a budget that its cheap derivations never exceed")
  void pbkdf2BudgetReportIsQuiet() {
    DefaultPasswordHashingService service = (DefaultPasswordHashingService)
        PasswordHashingServices.defaults(
            Pbkdf2Defaults.referencePolicy(),
            new SemaphoreKdfExecutionLimiter(KdfResourceBudget.defaults()));
    KdfBudgetReport report = service.kdfBudgetReport().orElseThrow();
    assertEquals(ResourceEstimate.UNKNOWN, report.preferredEstimate());
    assertEquals(16, report.concurrentRuns());
    assertFalse(report.exceedsBudgetOrHeap());

    DefaultPasswordHashingService unbounded = (DefaultPasswordHashingService)
        PasswordHashingServices.defaults(
            Pbkdf2Defaults.referencePolicy(),
            NoLimitKdfExecutionLimiter.INSTANCE);
    assertTrue(unbounded.kdfBudgetReport().isEmpty(), "no budget, no report");
  }
}
