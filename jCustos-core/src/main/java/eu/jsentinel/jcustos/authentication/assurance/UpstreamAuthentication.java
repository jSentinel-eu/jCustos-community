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

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Optional;
import java.util.SequencedSet;
import java.util.Set;

/**
 * What an upstream OpenID provider asserted about a federated login, and the level jCustos
 * assigned to it. The {@code acr} and {@code amr} values are kept as the provider sent them; the
 * {@code level} is the result of mapping them (an {@link AssuranceVocabulary}, or a
 * provider-specific mapper), where a value the mapper does not know yields
 * {@link AssuranceLevel#SINGLE_FACTOR}. The {@code level} is binding: the standard vocabulary
 * rates the login with exactly this level and treats {@code acr} and {@code amr} as the
 * provider's claims, which on their own raise nothing ({@link DefaultAssuranceVocabulary}).
 *
 * @param issuer the {@code iss} of the validated ID token; non-blank
 * @param acr    the {@code acr} claim, when present; non-blank
 * @param amr    the {@code amr} claim in the provider's order; empty when absent, no blank value
 * @param level  the level assigned to the login; non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record UpstreamAuthentication(
    String issuer,
    Optional<String> acr,
    Set<String> amr,
    AssuranceLevel level) {

  /**
   * Validates the components and copies {@code amr} into an unmodifiable set that keeps the
   * provider's order.
   *
   * @throws IllegalArgumentException when {@code issuer}, the {@code acr} or an {@code amr}
   *                                  value is blank
   */
  public UpstreamAuthentication {
    Objects.requireNonNull(issuer, "issuer");
    if (issuer.isBlank()) {
      throw new IllegalArgumentException("issuer must not be blank");
    }
    Objects.requireNonNull(acr, "acr");
    if (acr.isPresent() && acr.get().isBlank()) {
      throw new IllegalArgumentException("acr must not be blank");
    }
    amr = orderedCopy(amr, "amr");
    Objects.requireNonNull(level, "level");
  }

  static SequencedSet<String> orderedCopy(Set<String> values, String name) {
    Objects.requireNonNull(values, name);
    SequencedSet<String> copy = new LinkedHashSet<>();
    for (String value : values) {
      Objects.requireNonNull(value, name + " value");
      if (value.isBlank()) {
        throw new IllegalArgumentException(name + " values must not be blank");
      }
      copy.add(value);
    }
    return Collections.unmodifiableSequencedSet(copy);
  }
}
