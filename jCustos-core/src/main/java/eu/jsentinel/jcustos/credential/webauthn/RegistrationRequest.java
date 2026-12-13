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
package eu.jsentinel.jcustos.credential.webauthn;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.util.Objects;
import java.util.Optional;

/**
 * Everything {@link WebAuthnCeremonyService#startRegistration} needs (Architecture 4.1, 5.1,
 * 5.8): the account a new key is registered for, the name the authenticator shows, the binding
 * and, for an enrolment, the evidence that admits it.
 *
 * <p>{@link CeremonyKind#REGISTRATION} is a registration from a signed-in session; the service
 * requires a fresh proof of the account in that session and refuses with
 * {@link CeremonyError.FreshProofRequired} otherwise. It carries no enrolment link.</p>
 *
 * <p>{@link CeremonyKind#ENROLMENT} is a registration admitted by a redeemed one-time
 * enrolment link (Architecture 5.8) instead of a fresh proof. The caller's word is not enough:
 * the request carries the {@link EnrolmentLinkRecord} that {@link EnrolmentLinkStore#redeem}
 * returned, and this constructor refuses a record that is not consumed, not of the purpose
 * {@link TokenPurpose#ENROLMENT_LINK}, or issued for another tenant or account. The service
 * further refuses with {@link CeremonyError.EnrolmentLinkRejected} unless
 * {@link EnrolmentLinkStore#confirmsRedemption} confirms the record for its RP ID - the store
 * still holds it unchanged as consumed and it has not expired - so a record built or changed by
 * the caller admits nothing.</p>
 *
 * @param tenant        the account's tenant; non-null
 * @param subject       the account; non-null
 * @param displayName   what the authenticator shows as the account's name; non-blank, at most
 *                      {@value #MAX_DISPLAY_NAME_LENGTH} characters, no control characters
 * @param binding       the session or transaction the ceremony is bound to; non-null
 * @param kind          {@link CeremonyKind#REGISTRATION} or {@link CeremonyKind#ENROLMENT}
 * @param enrolmentLink the redeemed link for {@link CeremonyKind#ENROLMENT}, empty for
 *                      {@link CeremonyKind#REGISTRATION}; non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record RegistrationRequest(TenantId tenant, SubjectId subject, String displayName,
                                  CeremonyBinding binding, CeremonyKind kind,
                                  Optional<EnrolmentLinkRecord> enrolmentLink) {

  /** Upper bound on the length of the display name. */
  public static final int MAX_DISPLAY_NAME_LENGTH = 256;

  /**
   * Validates the components.
   *
   * @param tenant        the tenant
   * @param subject       the account
   * @param displayName   the display name
   * @param binding       the binding
   * @param kind          the registration kind
   * @param enrolmentLink the redeemed link of an enrolment
   * @throws IllegalArgumentException for a kind that is no registration, a display name that is
   *                                  blank, too long or contains control characters, a link on a
   *                                  {@link CeremonyKind#REGISTRATION}, or a missing, unconsumed
   *                                  or foreign link on a {@link CeremonyKind#ENROLMENT}
   */
  public RegistrationRequest {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(displayName, "displayName must not be null");
    Objects.requireNonNull(binding, "binding must not be null");
    Objects.requireNonNull(kind, "kind must not be null");
    Objects.requireNonNull(enrolmentLink, "enrolmentLink must not be null");
    if (displayName.isBlank() || displayName.length() > MAX_DISPLAY_NAME_LENGTH) {
      throw new IllegalArgumentException("displayName must have 1 to " + MAX_DISPLAY_NAME_LENGTH
          + " characters");
    }
    if (displayName.chars().anyMatch(Character::isISOControl)) {
      throw new IllegalArgumentException("displayName must not contain control characters");
    }
    if (!kind.isRegistration()) {
      throw new IllegalArgumentException("a registration request has kind REGISTRATION or "
          + "ENROLMENT, not " + kind);
    }
    if (kind == CeremonyKind.REGISTRATION && enrolmentLink.isPresent()) {
      throw new IllegalArgumentException("a registration from a session carries no enrolment "
          + "link");
    }
    if (kind == CeremonyKind.ENROLMENT) {
      EnrolmentLinkRecord link = enrolmentLink.orElseThrow(() -> new IllegalArgumentException(
          "an enrolment carries the redeemed enrolment link"));
      if (!link.purpose().equals(TokenPurpose.ENROLMENT_LINK)) {
        throw new IllegalArgumentException("the enrolment link has the purpose "
            + TokenPurpose.ENROLMENT_LINK.name());
      }
      if (link.state() != SingleUseState.CONSUMED) {
        throw new IllegalArgumentException("an enrolment needs a redeemed (consumed) link, not "
            + "one in state " + link.state());
      }
      if (!link.owner().tenant().equals(tenant) || !link.subject().equals(subject)) {
        throw new IllegalArgumentException("the enrolment link was issued for another account");
      }
    }
  }

  /**
   * A registration from a signed-in session.
   *
   * @param tenant      the tenant; non-null
   * @param subject     the account; non-null
   * @param displayName the display name; non-blank
   * @param binding     the session binding; non-null
   * @return the request
   */
  public static RegistrationRequest forAccount(TenantId tenant, SubjectId subject,
                                               String displayName, CeremonyBinding binding) {
    return new RegistrationRequest(tenant, subject, displayName, binding,
        CeremonyKind.REGISTRATION, Optional.empty());
  }

  /**
   * A registration admitted by a redeemed enrolment link, for the account the link was issued
   * for.
   *
   * @param redeemed    the record {@link EnrolmentLinkStore#redeem} returned; consumed; non-null
   * @param displayName the display name; non-blank
   * @param binding     the binding of the page that redeemed the link; non-null
   * @return the request
   */
  public static RegistrationRequest throughEnrolmentLink(EnrolmentLinkRecord redeemed,
                                                         String displayName,
                                                         CeremonyBinding binding) {
    Objects.requireNonNull(redeemed, "redeemed must not be null");
    return new RegistrationRequest(redeemed.owner().tenant(), redeemed.subject(), displayName,
        binding, CeremonyKind.ENROLMENT, Optional.of(redeemed));
  }
}
