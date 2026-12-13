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
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.util.EnumSet;
import java.util.Set;

/**
 * The proof methods an account can use for a step-up (Architecture 4.3 of 00.86.00): the
 * security key when it has one, TOTP when it enrolled, the password only when no role of the
 * account demands a security key. {@link StepUpService} intersects the answer with the
 * accepted methods of a {@link StepUpRequirement} and reports the result in
 * {@link StepUpCheck.Required#available()}.
 *
 * <p>The answer only steers the challenge an adapter offers; it never makes a requirement
 * easier to meet, which is decided by the proofs alone. The security-key and TOTP services of
 * 00.86.00 supply implementations that know the account; until one is configured,
 * {@link #accepted()} offers every method the requirement accepts.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface AvailableProofMethods {

  /**
   * The methods the account can use.
   *
   * @param tenant  the tenant; non-null
   * @param subject the subject; non-null
   * @return the methods; non-null, possibly empty
   */
  Set<ProofMethod> availableFor(TenantId tenant, SubjectId subject);

  /**
   * Every authentication factor - the default that leaves the choice to the requirement's
   * accepted methods. {@link ProofMethod#ENROLMENT_LINK} is no factor and is not offered.
   *
   * @return the source
   */
  static AvailableProofMethods accepted() {
    return (tenant, subject) -> EnumSet.complementOf(EnumSet.of(ProofMethod.ENROLMENT_LINK));
  }
}
