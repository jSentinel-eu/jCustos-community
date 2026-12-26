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
package eu.jsentinel.jcustos.credential.input;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * Reason that input was rejected by the {@link PasswordInputValidator}.
 *
 * <p>The enum values are deliberately structural so audit sinks and
 * registration-form messages can specialise without ever embedding the
 * supplied password material (CWE-209 / CWE-522).</p>
 *
 * <p>Since 00.84.00 the enum has the constant {@link #COMPROMISED}, since
 * 00.84.30 the constant {@link #SAME_AS_CURRENT}, since 00.87.00 the constant
 * {@link #REUSED}; an exhaustive {@code switch} over it needs a branch for each.</p>
 */
public enum PasswordInputViolation {
  TOO_SHORT,
  TOO_LONG,
  CONTAINS_CONTROL_CHARACTER,
  /** Password contains the user's username (case-insensitive). */
  CONTAINS_USERNAME,
  /** Password contains the local part of the user's email address. */
  CONTAINS_EMAIL_LOCAL_PART,
  /** Password contains the domain part of the user's email address. */
  CONTAINS_EMAIL_DOMAIN,
  /** Password contains an operator-supplied forbidden term. */
  CONTAINS_FORBIDDEN_TERM,
  /**
   * The configured
   * {@link eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordChecker}
   * lists the password - a blocklist of common passwords or a breach corpus
   * (NIST SP 800-63B §5.1.1.2, CWE-521). Reported by
   * {@code PasswordChangeService} for a new password; the constant does not say
   * which list matched, and an adapter must not either (CWE-209).
   *
   * @since 00.84.00
   */
  @ExperimentalJCustosApi
  COMPROMISED,
  /**
   * The new password is the one already stored. Reported by
   * {@code PasswordChangeService} once the current password has been verified;
   * a change that changes nothing satisfies neither
   * {@code CredentialStatus.MUST_CHANGE} nor the rotation proof of a secret
   * declared compromised (SB22, CWE-620). The constant is never reported for
   * an unverified current password, so it says nothing the caller has not
   * already proven (CWE-203).
   *
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  SAME_AS_CURRENT,
  /**
   * The new password is one of the account's earlier passwords that the configured
   * {@link eu.jsentinel.jcustos.credential.history.PasswordHistoryService} retains. Reported by
   * {@code PasswordChangeService} with
   * {@code withPasswordHistory(...)} once the current password has been verified, like
   * {@link #SAME_AS_CURRENT}: the history is never consulted for an unverified current
   * password, so the constant tells nobody which passwords an account used before who has not
   * just proven the current one (SL043, CWE-203, CWE-521).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  REUSED
}
