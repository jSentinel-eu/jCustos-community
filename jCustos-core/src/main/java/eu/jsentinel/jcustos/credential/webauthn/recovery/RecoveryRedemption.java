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
package eu.jsentinel.jcustos.credential.webauthn.recovery;

import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.util.Objects;

/**
 * A redeemed recovery code (Architecture 4.4, 5.7 of 00.86.00): the proof the session receives,
 * and how many codes of the generation are left. Below {@link #LOW_THRESHOLD} the adapters point
 * the holder to a new generation.
 *
 * @param tenant     the account's tenant; non-null
 * @param subject    the account; non-null
 * @param generation the generation of the redeemed code; at least one
 * @param remaining  how many unused codes of the generation remain; not negative
 * @param proof      the {@link ProofMethod#RECOVERY_CODE} proof to record for the session;
 *                   non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record RecoveryRedemption(TenantId tenant, SubjectId subject, long generation,
                                 int remaining, AuthenticationProof proof) {

  /** Fewer remaining codes than this ({@value}) prompt a new generation (Architecture 5.7). */
  public static final int LOW_THRESHOLD = 3;

  /** Validates the components. */
  public RecoveryRedemption {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    if (generation < 1) {
      throw new IllegalArgumentException("generation must be >= 1, was " + generation);
    }
    if (remaining < 0) {
      throw new IllegalArgumentException("remaining must not be negative, was " + remaining);
    }
    Objects.requireNonNull(proof, "proof must not be null");
    if (proof.method() != ProofMethod.RECOVERY_CODE) {
      throw new IllegalArgumentException("a redemption proves RECOVERY_CODE, not "
          + proof.method());
    }
  }

  /**
   * @return {@code true} when fewer than {@link #LOW_THRESHOLD} codes remain
   */
  public boolean runningLow() {
    return remaining < LOW_THRESHOLD;
  }
}
