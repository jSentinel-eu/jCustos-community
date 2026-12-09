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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.InternalAuditEventType;

/**
 * Receives every outcome of a {@link DefaultPasswordHashingService}
 * verification (SB19, CWE-778, CWE-223).
 *
 * <p>The pipeline calls {@link #onOutcome(CredentialVerificationResult)}
 * exactly once for every {@code verify(...)}, every
 * {@code verifyAgainstNothing(...)} and every verification the KDF limiter
 * shed, after the verdict and before the result is returned to the caller.
 * The pipeline knows neither the user nor the client, so an observer sees
 * the classification of the outcome only; user-related audit events are
 * the business of {@link eu.jsentinel.jcustos.credential.password.audit.CredentialAuditPublisher},
 * which {@link ConstantCostCredentialCheck} drives.</p>
 *
 * <p><strong>Contract:</strong> an observer must return quickly and must
 * not block on a remote system &mdash; it runs on the login thread, inside
 * the verification time floor. A {@link RuntimeException} it throws is
 * caught and logged by the pipeline as {@code credential/observer-failure};
 * it never breaks the verification. The result it receives is the one the
 * caller receives; it must not be passed to a public surface, because a
 * {@link CredentialVerificationResult.Failed} carries the internal
 * classification and, for a provider error, the provider's diagnostic.</p>
 *
 * @since 00.84.30
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface CredentialVerificationObserver {

  /** Observer that ignores every outcome; the default of the pipeline. */
  CredentialVerificationObserver NONE = result -> { };

  /**
   * Called once for every outcome of a verification.
   *
   * @param result the outcome the pipeline returns to its caller; non-null
   */
  void onOutcome(CredentialVerificationResult result);

  /**
   * Called for an event the pipeline raises in addition to an outcome, right
   * after {@link #onOutcome(CredentialVerificationResult)} for the same
   * result and under the same contract.
   *
   * <p>At present the only such event is
   * {@link InternalAuditEventType#VERIFICATION_SUCCEEDED_BELOW_MINIMUM}
   * (SB24): a {@link CredentialVerificationResult.Verified} whose stored hash
   * falls below the policy's minimum parameters and is due for a rehash. The
   * default ignores every event.</p>
   *
   * <p>Like {@link #onOutcome(CredentialVerificationResult)}, this is called
   * for every verify call, not only for a sign-in: the password-history check
   * verifies candidates against retained history entries through the same
   * pipeline, and a matching history entry below the minimum raises the event
   * too, repeatedly, because history entries are never rehashed.</p>
   *
   * @param type   the internal classification of the event; non-null
   * @param result the outcome the event belongs to; non-null
   * @since 00.84.30
   */
  default void onAuditEvent(InternalAuditEventType type, CredentialVerificationResult result) {
    // ignored by default
  }
}
