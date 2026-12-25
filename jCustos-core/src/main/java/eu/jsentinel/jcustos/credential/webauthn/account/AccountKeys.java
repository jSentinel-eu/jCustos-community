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
package eu.jsentinel.jcustos.credential.webauthn.account;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.webauthn.policy.AccountKeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.policy.EffectiveSecurityKeyRule;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * The keys of an account and where the account stands against its rule - what the account page
 * shows (Architecture 3.3, 4.5, 5.1, 7.1 of 00.86.00). Built by
 * {@link SecurityKeyAccountService#myKeys}.
 *
 * <p>When the rule of the account cannot be decided (a policy conflict, a role source or
 * hierarchy that fails), {@link #rule()} and {@link #status()} are empty and no key
 * {@linkplain SecurityKeySummary#countsForRule() counts}: the page shows the keys but offers
 * nothing the rule would have to permit (fail closed).</p>
 *
 * @param keys   the account's keys at the RP ID, in every status, oldest registration first;
 *               an unmodifiable copy is kept; non-null
 * @param rule   the account's effective rule, when it can be decided; non-null
 * @param status where the account stands against the rule, when it can be decided; non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record AccountKeys(List<SecurityKeySummary> keys,
                          Optional<EffectiveSecurityKeyRule> rule,
                          Optional<AccountKeyStatus> status) {

  /** Validates the components and copies the keys. */
  public AccountKeys {
    keys = List.copyOf(Objects.requireNonNull(keys, "keys must not be null"));
    Objects.requireNonNull(rule, "rule must not be null");
    Objects.requireNonNull(status, "status must not be null");
    if (rule.isEmpty() && status.isPresent()) {
      throw new IllegalArgumentException("a status needs a rule");
    }
  }

  /** @return the active keys that count for the rule */
  public int compliantKeys() {
    return (int) keys.stream().filter(SecurityKeySummary::countsForRule).count();
  }

  /**
   * Whether the holder may register keys at all.
   *
   * <p>Since 00.87.00 (SC004) not when the enrolment period has ended and the account holds no
   * accepted key ({@link AccountKeyStatus.EnrolmentOverdue#nothingEnrolled()}): then only an
   * enrolment link of an administrator registers its first key (Architecture 5.1, 5.8), and the
   * ceremony service refuses a registration from the session as
   * {@code webauthn/enrolment-period-ended}. An account that holds some keys, but fewer than the
   * minimum, may still add one - with a fresh proof of a second factor (Architecture 5.6).</p>
   *
   * @return {@code true} when the rule is decided and offers security keys, unless the account
   *     is overdue without any accepted key
   */
  public boolean mayAddKeys() {
    if (status.isPresent()
        && status.get() instanceof AccountKeyStatus.EnrolmentOverdue overdue
        && overdue.nothingEnrolled()) {
      return false;
    }
    return rule.map(EffectiveSecurityKeyRule::offersSecurityKeys).orElse(false);
  }

  /**
   * Whether the enrolment period has ended while the account holds some accepted keys, but
   * fewer than the minimum - the replacement case of Architecture 5.6, in which a key is still
   * added from a session with a fresh proof of a second factor.
   *
   * @return {@code true} for {@link AccountKeyStatus.EnrolmentOverdue} with at least one key
   * @since 00.87.00
   */
  public boolean overdueWithKeys() {
    return status.isPresent()
        && status.get() instanceof AccountKeyStatus.EnrolmentOverdue overdue
        && !overdue.nothingEnrolled();
  }

  /**
   * How many more keys of the rule's class the account must register to meet a requirement
   * with keys - the count behind the guidance to register a second key at once (Architecture
   * 5.1).
   *
   * @return {@code 0} when the account meets its rule, the rule demands nothing, does not count
   *         keys or cannot be decided; otherwise the rule's minimum (at least one) less the
   *         compliant keys
   */
  public int keysStillNeeded() {
    if (rule.isEmpty() || status.isEmpty() || status.get().meetsRule()) {
      return 0;
    }
    EffectiveSecurityKeyRule effective = rule.get();
    if (!effective.isRequired() || !effective.offersSecurityKeys()) {
      return 0;
    }
    return Math.max(0, Math.max(1, effective.minimumKeys()) - compliantKeys());
  }
}
