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
package eu.jsentinel.jcustos.credential.webauthn.emergency;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.InternalAuditEventType;

import java.util.Objects;
import java.util.Optional;

/**
 * The outcome of {@link EmergencyPukHasher#check} (SC003): the PUK matches, it does not, or the
 * stored hash cannot be verified by the current password pipeline at all.
 *
 * <p>{@link Unverifiable} does not depend on the PUK presented - only on the stored envelope
 * and the configuration (a pepper key removed, an algorithm or provider missing, parameters
 * above the policy's maximum, a newer policy version, an unreadable envelope). It therefore
 * tells nothing about the PUK: every PUK, the right one included, is refused in that state.
 * The emergency command runs for an operator who has the host anyway, where the distinction is
 * admissible; a caller must still refuse the access.</p>
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public sealed interface PukCheck
    permits PukCheck.Match, PukCheck.Mismatch, PukCheck.Unverifiable {

  /**
   * The PUK matches the stored hash.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  record Match() implements PukCheck {
  }

  /**
   * The PUK does not match the stored hash, or no hash is stored. Counts as a failed attempt.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  record Mismatch() implements PukCheck {
  }

  /**
   * The stored hash cannot be verified by the current password pipeline; any PUK would be
   * refused. Not a failed attempt of the presented PUK.
   *
   * @param reason      the pipeline's internal classification, for example
   *                    {@link InternalAuditEventType#VERIFICATION_FAILED_UNKNOWN_PEPPER_KEY};
   *                    {@link InternalAuditEventType#VERIFICATION_FAILED_DECODE_ERROR} for a
   *                    stored value that is no readable PUK envelope; non-null
   * @param pepperKeyId the pepper key the stored envelope names, when it is readable and names
   *                    one; non-null
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  record Unverifiable(InternalAuditEventType reason, Optional<String> pepperKeyId)
      implements PukCheck {

    /** Validates the components. */
    public Unverifiable {
      Objects.requireNonNull(reason, "reason must not be null");
      Objects.requireNonNull(pepperKeyId, "pepperKeyId must not be null");
    }
  }
}
