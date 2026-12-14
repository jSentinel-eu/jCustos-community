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

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * A key the holder removed (Architecture 4.5, 5.6 of 00.86.00), and where the account stands
 * afterwards.
 *
 * <p>When the removal leaves an account with a requirement short of the keys its rule demands
 * - one of two keys lost - the service starts the replacement period: the account state
 * receives the deadline {@code now + enrolmentGracePeriod} ({@link #replacementDeadline()}), and
 * the account reads as {@link AccountKeyStatus.UnderProvisioned} until a replacement is
 * registered or as {@link AccountKeyStatus.EnrolmentOverdue} once the period ends. The roles of
 * the requirement are withheld meanwhile (open point 5).</p>
 *
 * @param removed             the key as it was before the removal; non-null
 * @param statusAfter         where the account stands after the removal, when its rule can be
 *                            decided; non-null
 * @param replacementDeadline the deadline of the replacement period the removal started, when
 *                            it started one; non-null
 * @param at                  the time of the removal; non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record KeyRemoved(SecurityKeySummary removed,
                         Optional<AccountKeyStatus> statusAfter,
                         Optional<Instant> replacementDeadline,
                         Instant at) {

  /** Validates the components. */
  public KeyRemoved {
    Objects.requireNonNull(removed, "removed must not be null");
    Objects.requireNonNull(statusAfter, "statusAfter must not be null");
    Objects.requireNonNull(replacementDeadline, "replacementDeadline must not be null");
    Objects.requireNonNull(at, "at must not be null");
  }
}
