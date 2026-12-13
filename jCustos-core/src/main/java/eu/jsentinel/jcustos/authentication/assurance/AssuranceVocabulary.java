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

import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * The language in which jCustos states how a session was authenticated: {@code amr} values
 * (RFC 8176) and an {@link AssuranceLevel} for a list of proofs, and the {@code acr} value of a
 * level in both directions. {@link #standard()} is the shipped default
 * ({@link DefaultAssuranceVocabulary}); an application may replace it, for example to use the
 * {@code acr} values its relying parties already know.
 *
 * <p>Outgoing values ({@link #amrOf}, {@link #acrOf}) end up in tokens that jCustos issues;
 * incoming values ({@link #levelOfAcr}, {@link #levelOfAmr}) come from an upstream OpenID
 * provider. A value the vocabulary does not know maps to nothing; the caller then treats the
 * login as {@link AssuranceLevel#SINGLE_FACTOR} (decision BR-2) and never rejects it for that
 * reason alone.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public interface AssuranceVocabulary {

  /**
   * The {@code amr} values (RFC 8176) of a list of proofs, without duplicates.
   *
   * @param proofs the proofs of one session; non-null, may be empty
   * @return the values, in a stable order; empty for an empty list
   */
  Set<String> amrOf(List<AuthenticationProof> proofs);

  /**
   * The level a list of proofs reaches together.
   *
   * @param proofs the proofs of one session; non-null and not empty
   * @return the level
   * @throws IllegalArgumentException when {@code proofs} is empty - without a proof there is no
   *                                  authentication to rate
   */
  AssuranceLevel levelOf(List<AuthenticationProof> proofs);

  /**
   * The {@code acr} value jCustos writes for a level (outgoing).
   *
   * @param level the level; non-null
   * @return the value, or empty when this vocabulary names no value for the level
   */
  Optional<String> acrOf(AssuranceLevel level);

  /**
   * The level an {@code acr} value of an issuer stands for (incoming).
   *
   * @param issuer the issuer that asserted the value; non-null
   * @param acr    the value; non-null
   * @return the level, or empty when the value is unknown to this vocabulary
   */
  Optional<AssuranceLevel> levelOfAcr(String issuer, String acr);

  /**
   * The level a set of {@code amr} values of an issuer stands for (incoming). The default
   * implementation knows no value and answers empty.
   *
   * @param issuer the issuer that asserted the values; non-null
   * @param amr    the values; non-null
   * @return the level, or empty when no value is known to this vocabulary
   */
  default Optional<AssuranceLevel> levelOfAmr(String issuer, Set<String> amr) {
    Objects.requireNonNull(issuer, "issuer");
    Objects.requireNonNull(amr, "amr");
    return Optional.empty();
  }

  /**
   * The {@code acr} values this vocabulary writes, weakest level first and without duplicates;
   * the source for the {@code acr_values_supported} metadata of an authorisation server.
   *
   * @return the values; empty when the vocabulary names none
   */
  default List<String> supportedAcrValues() {
    return Arrays.stream(AssuranceLevel.values())
        .map(this::acrOf)
        .flatMap(Optional::stream)
        .distinct()
        .toList();
  }

  /**
   * The shipped default: {@code amr} after RFC 8176 and the {@code acr} values of decision BR-1
   * ({@code urn:jcustos:acr:sf}, {@code urn:jcustos:acr:mfa}, {@code phr}, {@code phrh}).
   *
   * @return the default vocabulary
   */
  static AssuranceVocabulary standard() {
    return DefaultAssuranceVocabulary.standard();
  }
}
