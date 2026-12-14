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
package eu.jsentinel.jcustos.authentication.totp.service;

import eu.jsentinel.jcustos.audit.ProofUse;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.totp.TotpParameters;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.util.Objects;

/**
 * An accepted TOTP code (TOTP concept A.5 of 00.86.00): the proof the session receives and the
 * clock drift the code showed.
 *
 * <p>For a sign-in the adapter binds the subject, rotates the session and records the proof next
 * to the password ({@code {PASSWORD, TOTP}}); a step-up has recorded it already.</p>
 *
 * @param tenant  the account's tenant; non-null
 * @param subject the account; non-null
 * @param use     what the code was given for; {@link ProofUse#SECOND_FACTOR} or
 *                {@link ProofUse#STEP_UP}
 * @param proof   the {@link ProofMethod#TOTP} proof; non-null
 * @param drift   the code's distance from the current time step: -1, 0 or +1
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record TotpVerification(TenantId tenant, SubjectId subject, ProofUse use,
                               AuthenticationProof proof, int drift) {

  /** Validates the components. */
  public TotpVerification {
    Objects.requireNonNull(tenant, "tenant");
    Objects.requireNonNull(subject, "subject");
    Objects.requireNonNull(use, "use");
    if (use == ProofUse.PASSWORDLESS) {
      throw new IllegalArgumentException("a TOTP code is never a passwordless sign-in");
    }
    Objects.requireNonNull(proof, "proof");
    if (proof.method() != ProofMethod.TOTP) {
      throw new IllegalArgumentException("a TOTP verification proves TOTP, not " + proof.method());
    }
    if (Math.abs(drift) > TotpParameters.MAX_WINDOW) {
      throw new IllegalArgumentException("drift must be between -" + TotpParameters.MAX_WINDOW
          + " and " + TotpParameters.MAX_WINDOW + ", was " + drift);
    }
  }
}
