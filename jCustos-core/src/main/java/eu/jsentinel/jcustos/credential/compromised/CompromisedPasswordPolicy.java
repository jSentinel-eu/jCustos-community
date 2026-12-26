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

import java.util.Objects;

/**
 * Operator-controlled policy that governs when the compromised
 * password check runs and how a failed check is interpreted.
 *
 * <p>Defaults:</p>
 * <ul>
 *   <li>{@code checkOnSetOrChange} = true — NIST SP 800-63B §5.1.1</li>
 *   <li>{@code checkOnLogin} = false — and it has no effect when set:
 *       the library never checks a password at login (see
 *       {@link #checkOnLogin()}).</li>
 *   <li>{@code onFailure} = {@link CheckFailurePolicy#ALLOW} for
 *       online checkers; deployments that prefer fail-closed should
 *       set this to {@link CheckFailurePolicy#BLOCK} explicitly.</li>
 * </ul>
 *
 * @param checkOnSetOrChange whether a password that is set, changed or reset is checked
 * @param checkOnLogin       no effect; deprecated for removal since 00.87.00 (SL035), see
 *                           {@link #checkOnLogin()}
 * @param onFailure          how a check without a verdict counts; non-null
 */
public record CompromisedPasswordPolicy(
    boolean checkOnSetOrChange,
    boolean checkOnLogin,
    CheckFailurePolicy onFailure) {

  public CompromisedPasswordPolicy {
    Objects.requireNonNull(onFailure, "onFailure");
  }

  /**
   * Has no effect and is deprecated for removal (since 00.87.00, SL035, CWE-440).
   *
   * <p>No flow of jCustos reads it: the compromised-password check runs only where a password is
   * set, changed or reset ({@code PasswordChangeService}, {@code PasswordResetService}, an adapter
   * that runs {@link CompromisedPasswordScreen}), never at login - a check on every login would
   * leak timing information and burn the rate-limit budget of an online checker (CWE-203,
   * CWE-307). Up to 00.86.00 the record documented the component as a switch, and a policy built
   * with {@code true} behaved exactly like one built with {@code false}, without any notice.
   * {@link CompromisedPasswordScreen} now logs
   * {@code credential/compromised-check-on-login-not-supported} at WARN when it is built with
   * such a policy. An application that wants to screen at login does so itself, after a
   * successful verification.</p>
   *
   * @return the value the policy was built with; it changes nothing
   */
  @Deprecated(since = "00.87.00", forRemoval = true)
  public boolean checkOnLogin() {
    return checkOnLogin;
  }

  /**
   * Defaults: check on set / change only, allow on check failure.
   */
  public static CompromisedPasswordPolicy defaults() {
    return new CompromisedPasswordPolicy(true, false, CheckFailurePolicy.ALLOW);
  }

  /**
   * Fail-closed variant: any check failure rejects the change.
   */
  public static CompromisedPasswordPolicy failClosed() {
    return new CompromisedPasswordPolicy(true, false, CheckFailurePolicy.BLOCK);
  }

  /**
   * Disabled variant: no check is ever invoked. Callers can use
   * this to short-circuit the compromised-password pipeline
   * without removing the SPI binding.
   */
  public static CompromisedPasswordPolicy disabled() {
    return new CompromisedPasswordPolicy(false, false, CheckFailurePolicy.ALLOW);
  }
}
