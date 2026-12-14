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

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authentication.assurance.AvailableProofMethods;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialStore;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.EnumSet;
import java.util.Objects;
import java.util.Set;

/**
 * Puts TOTP into the step-up offer of an account (Architecture 4.3 of 00.86.00; TOTP concept A.1):
 * an {@link AvailableProofMethods} that names {@link ProofMethod#TOTP} exactly when the account's
 * rule accepts TOTP and the account has an active credential. An account with a hardware
 * requirement is never offered TOTP, whatever it holds.
 *
 * <pre>{@code
 * AvailableProofMethods available = TotpProofMethods.including(
 *     AvailableProofMethods.accepted(), totpCredentials, totpEligibility);
 * StepUpService stepUp = new StoreBackedStepUpService(assurances, available,
 *     AssuranceVocabulary.standard(), audit, clock);
 * }</pre>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class TotpProofMethods {

  private TotpProofMethods() {
    throw new AssertionError("no instances");
  }

  /**
   * The methods of {@code base}, with TOTP decided by the account's credential and rule.
   *
   * @param base        the other methods of the account; its answer for TOTP is ignored;
   *                    non-null
   * @param credentials the active TOTP credentials; non-null
   * @param eligibility whether the account may use TOTP; non-null
   * @return the source; a rule or store that fails leaves TOTP out
   */
  public static AvailableProofMethods including(AvailableProofMethods base,
                                                TotpCredentialStore credentials,
                                                TotpEligibility eligibility) {
    Objects.requireNonNull(base, "base");
    Objects.requireNonNull(credentials, "credentials");
    Objects.requireNonNull(eligibility, "eligibility");
    return (tenant, subject) -> {
      Set<ProofMethod> others = base.availableFor(tenant, subject);
      EnumSet<ProofMethod> methods = others == null || others.isEmpty()
          ? EnumSet.noneOf(ProofMethod.class)
          : EnumSet.copyOf(others);
      methods.remove(ProofMethod.TOTP);
      Result<Boolean, String> allowed = TotpServiceSupport.judge(
          () -> eligibility.allows(tenant, subject), "TOTP for the account");
      if (allowed.isSuccess() && allowed.getOrThrow()) {
        try {
          if (credentials.find(tenant, subject).isPresent()) {
            methods.add(ProofMethod.TOTP);
          }
        } catch (RuntimeException storeFailure) {
          HasLogger.staticLogger().warn("totp/store-failed: the credential could not be read: {}",
              storeFailure.getClass().getName());
        }
      }
      return methods;
    };
  }
}
