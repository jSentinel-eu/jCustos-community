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
import java.util.EnumSet;
import java.util.Objects;
import java.util.Set;

/**
 * The answer of a {@link StepUpService} to a {@link StepUpRequirement} (Architecture 4.3 of
 * 00.86.00): the session either meets it, with the proof that does, or the step-up is
 * required.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public sealed interface StepUpCheck permits StepUpCheck.Satisfied, StepUpCheck.Required {

  /**
   * The session meets the requirement.
   *
   * @param proof the newest fresh proof of an accepted method; non-null
   */
  record Satisfied(AuthenticationProof proof) implements StepUpCheck {
    /** Validates the component. */
    public Satisfied {
      Objects.requireNonNull(proof, "proof must not be null");
    }
  }

  /**
   * The session does not meet the requirement; the adapter challenges the subject.
   *
   * @param requirement the requirement to meet; non-null
   * @param available   the accepted methods the account can use for the step-up - a subset of
   *                    {@link StepUpRequirement#accepted()}; empty when the account has none,
   *                    and the adapter then refuses instead of challenging
   */
  record Required(StepUpRequirement requirement, Set<ProofMethod> available)
      implements StepUpCheck {

    /**
     * Validates the components and copies {@code available}.
     *
     * @throws IllegalArgumentException when {@code available} names a method the requirement
     *                                  does not accept
     */
    public Required {
      Objects.requireNonNull(requirement, "requirement must not be null");
      Objects.requireNonNull(available, "available must not be null");
      available = available.isEmpty()
          ? Set.of()
          : Collections.unmodifiableSet(EnumSet.copyOf(available));
      if (!requirement.accepted().containsAll(available)) {
        throw new IllegalArgumentException("available holds a method the requirement does not "
            + "accept");
      }
    }

    /**
     * Whether the account can meet the step-up at all.
     *
     * @return {@code true} when at least one accepted method is available
     */
    public boolean satisfiable() {
      return !available.isEmpty();
    }
  }
}
