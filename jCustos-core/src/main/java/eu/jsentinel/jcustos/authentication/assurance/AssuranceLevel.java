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
package eu.jsentinel.jcustos.authentication.assurance;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Objects;

/**
 * How strongly a session is authenticated, ordered from the weakest to the strongest level. The
 * declaration order is the ranking: a higher level satisfies every requirement for a lower one
 * ({@link #satisfies(AssuranceLevel)}).
 *
 * <p>The levels describe the proofs, not the account: an {@link AssuranceVocabulary} derives the
 * level of a session from its {@link AuthenticationProof}s, and translates a level into an
 * outgoing {@code acr} value and an incoming {@code acr} back into a level.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public enum AssuranceLevel {

  /** One factor: a password alone, a recovery code alone, an enrolment link. */
  SINGLE_FACTOR,

  /**
   * Two or more factors of different kinds that are not phishing-resistant: password and TOTP,
   * password and recovery code.
   */
  MULTI_FACTOR,

  /** A WebAuthn proof (origin-bound), for example a synchronised passkey (BE = 1). */
  PHISHING_RESISTANT,

  /** A WebAuthn proof with a device-bound key (BE = 0): a hardware security key. */
  HARDWARE_BOUND;

  /**
   * Whether this level meets a minimum: the same level or a stronger one.
   *
   * @param minimum the level required; non-null
   * @return {@code true} when this level is at least {@code minimum}
   */
  public boolean satisfies(AssuranceLevel minimum) {
    return compareTo(Objects.requireNonNull(minimum, "minimum")) >= 0;
  }

  /**
   * The stronger of two levels.
   *
   * @param first  a level; non-null
   * @param second another level; non-null
   * @return {@code first} when it is at least as strong as {@code second}, else {@code second}
   */
  public static AssuranceLevel strongest(AssuranceLevel first, AssuranceLevel second) {
    Objects.requireNonNull(first, "first");
    Objects.requireNonNull(second, "second");
    return first.satisfies(second) ? first : second;
  }
}
