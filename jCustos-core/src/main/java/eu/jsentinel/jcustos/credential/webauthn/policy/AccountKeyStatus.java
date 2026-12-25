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
package eu.jsentinel.jcustos.credential.webauthn.policy;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Instant;
import java.util.Objects;

/**
 * Where an account stands against its effective rule (Architecture 3.3 of 00.86.00). Derived,
 * never stored. While the status does not {@linkplain #meetsRule() meet the rule} the roles
 * that brought the requirement are withheld (open point 5).
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public sealed interface AccountKeyStatus {

  /**
   * @return {@code true} for {@link NotRequired} and {@link Satisfied}
   */
  default boolean meetsRule() {
    return this instanceof NotRequired || this instanceof Satisfied;
  }

  /** The rule demands nothing. */
  record NotRequired() implements AccountKeyStatus {
  }

  /** The account holds what the rule demands. */
  record Satisfied() implements AccountKeyStatus {
  }

  /**
   * The enrolment period runs and the account holds no accepted factor yet.
   *
   * @param deadline end of the period; non-null
   */
  record EnrolmentPending(Instant deadline) implements AccountKeyStatus {
    /** Validates the deadline. */
    public EnrolmentPending {
      Objects.requireNonNull(deadline, "deadline must not be null");
    }
  }

  /**
   * The enrolment period runs and the account holds fewer keys than the rule's minimum.
   *
   * @param active   the accepted keys the account holds; at least one
   * @param minimum  the rule's minimum; larger than {@code active}
   * @param deadline end of the period; non-null
   */
  record UnderProvisioned(int active, int minimum, Instant deadline) implements AccountKeyStatus {
    /** Validates the components. */
    public UnderProvisioned {
      if (active < 1 || minimum <= active) {
        throw new IllegalArgumentException("under-provisioned needs 1 <= active < minimum, was "
            + active + " of " + minimum);
      }
      Objects.requireNonNull(deadline, "deadline must not be null");
    }
  }

  /**
   * The enrolment period ended, or none was recorded, without what the rule demands.
   *
   * <p>Since 00.87.00 (SC004) the status tells an account that never registered an accepted
   * key - or lost all of them - ({@link #nothingEnrolled()}, {@code active == 0}) from one that
   * holds some, but fewer than the minimum. After the period only the second may still register
   * a key from a session, and only with a fresh proof of a second factor (the replacement of
   * Architecture 5.6); the first is left with an enrolment link of an administrator
   * (Architecture 5.1, 5.8).</p>
   *
   * @param active  the accepted active keys the account holds; {@code 0} when the rule does not
   *                count keys; not negative and below {@code minimum}
   * @param minimum the rule's minimum of keys, at least one
   */
  record EnrolmentOverdue(int active, int minimum) implements AccountKeyStatus {

    /** Validates the components. */
    public EnrolmentOverdue {
      if (active < 0 || minimum < 1 || active >= minimum) {
        throw new IllegalArgumentException("overdue needs 0 <= active < minimum, was " + active
            + " of " + minimum);
      }
    }

    /**
     * An overdue account about which nothing is known: read as holding no accepted key (fail
     * closed).
     *
     * @deprecated since 00.87.00; name what the account holds with
     *     {@link #EnrolmentOverdue(int, int)}
     */
    @Deprecated(since = "00.87.00")
    public EnrolmentOverdue() {
      this(0, 1);
    }

    /**
     * @return {@code true} when the account holds no accepted key - it never registered one, or
     *     lost all of them
     * @since 00.87.00
     */
    public boolean nothingEnrolled() {
      return active == 0;
    }
  }
}
