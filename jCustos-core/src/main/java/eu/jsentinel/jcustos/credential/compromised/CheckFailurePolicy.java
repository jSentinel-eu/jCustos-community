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
package eu.jsentinel.jcustos.credential.compromised;

/**
 * Operator-configured behaviour when a
 * {@link CompromisedPasswordChecker} returns
 * {@link CompromisedPasswordResult.CheckFailed}.
 *
 * <p>Mirrors the language used in NIST SP 800-63B §5.1.1 and
 * OWASP ASVS V2.1: a compromised-password check is a *control*,
 * and the failure mode of that control must be a *deliberate*
 * choice.</p>
 */
public enum CheckFailurePolicy {

  /**
   * Treat a failed check as {@code Clean} — the change proceeds.
   * Default for online checkers where availability would otherwise
   * cause an outage in the credential pipeline.
   *
   * <p>Since 00.87.00 (SL034, CWE-778) the failure stays visible:
   * {@link CompromisedPasswordScreen} answers
   * {@code Outcome.ACCEPTED_UNCHECKED}, and it and
   * {@link CompositeCompromisedPasswordChecker} log
   * {@code credential/compromised-check-failed} at WARN for the first
   * failure and then at most once a minute, with the number of failed
   * checks so far. Up to 00.86.00 the failure was logged at debug level
   * only.</p>
   */
  ALLOW,

  /**
   * Treat a failed check as {@code Clean}, like {@link #ALLOW}, but log
   * {@code credential/compromised-check-failed} at WARN for every failed
   * check, with the failure reason (since 00.84.00), instead of once a
   * minute.
   *
   * <p>Under both policies {@code PasswordChangeService} and
   * {@code PasswordResetService} publish the audit event
   * {@code CompromisedPasswordCheckFailed} for every check without a
   * verdict (since 00.87.00, SL034); up to 00.86.00 the library had no
   * audit event for it.</p>
   */
  WARN,

  /**
   * Treat a failed check as a definitive negative outcome — the
   * change is rejected. Suited for high-assurance deployments
   * where a missing check is worse than a denied change. The
   * rejection is not a verdict on the password: since 00.84.00
   * {@code PasswordChangeService} answers
   * {@code VerificationUnavailable} ("try again later"), not
   * {@code NewPasswordRejected(COMPROMISED)}.
   */
  BLOCK
}
