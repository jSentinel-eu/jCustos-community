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
package eu.jsentinel.jcustos.credential.webauthn.enrolment;

import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding;
import eu.jsentinel.jcustos.credential.webauthn.RegistrationRequest;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkRecord;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.util.Objects;

/**
 * A redeemed enrolment link (Architecture-WebAuthn 5.8 step 4): the consumed record that admits
 * registrations of kind {@code ENROLMENT} until the link's own expiry, and the proof
 * {@code ENROLMENT_LINK} for an adapter that keeps an enrolment session. Such a session allows
 * the registration and nothing else; afterwards the holder signs in as usual.
 *
 * @param link  the consumed record, as the store returned it; non-null
 * @param proof the proof {@code ENROLMENT_LINK} of the redemption; non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record RedeemedEnrolment(EnrolmentLinkRecord link, AuthenticationProof proof) {

  /** Validates the components. */
  public RedeemedEnrolment {
    Objects.requireNonNull(link, "link must not be null");
    Objects.requireNonNull(proof, "proof must not be null");
    if (link.state() != SingleUseState.CONSUMED) {
      throw new IllegalArgumentException("a redeemed enrolment carries the consumed link");
    }
  }

  /** @return the tenant of the account */
  public TenantId tenant() {
    return link.owner().tenant();
  }

  /** @return the account the link registers keys for */
  public SubjectId subject() {
    return link.subject();
  }

  /**
   * The registration this enrolment admits.
   *
   * @param displayName what the authenticator shows as the account's name; non-blank
   * @param binding     the binding of the page that redeemed the link; non-null
   * @return the request of kind {@code ENROLMENT}
   */
  public RegistrationRequest registrationRequest(String displayName, CeremonyBinding binding) {
    return RegistrationRequest.throughEnrolmentLink(link, displayName, binding);
  }
}
