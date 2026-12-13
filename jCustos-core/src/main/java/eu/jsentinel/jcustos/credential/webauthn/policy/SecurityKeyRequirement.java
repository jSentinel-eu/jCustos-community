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

/**
 * Whether a role demands a second factor or security key (Architecture 4.2 of 00.86.00).
 * Several roles merge to the strictest: {@link #REQUIRED} &gt; {@link #OPTIONAL} &gt;
 * {@link #DISABLED}.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public enum SecurityKeyRequirement {
  /** The role is withheld until the account proves the factor the rule names. */
  REQUIRED,
  /** Security keys (and, where the rule accepts it, TOTP) are offered but not demanded. */
  OPTIONAL,
  /** The role offers nothing; in a merge such a rule contributes nothing. */
  DISABLED;

  /**
   * The rank used by the merge.
   *
   * @return 2 for {@link #REQUIRED}, 1 for {@link #OPTIONAL}, 0 for {@link #DISABLED}
   */
  public int strictness() {
    return switch (this) {
      case REQUIRED -> 2;
      case OPTIONAL -> 1;
      case DISABLED -> 0;
    };
  }

  /**
   * The stricter of two requirements.
   *
   * @param other the other requirement; non-null
   * @return this requirement when it is at least as strict as {@code other}, otherwise
   *     {@code other}
   */
  public SecurityKeyRequirement stricterOf(SecurityKeyRequirement other) {
    return strictness() >= other.strictness() ? this : other;
  }
}
