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
package eu.jsentinel.jcustos.webauthn;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyKind;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.UserVerification;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Everything {@link WebAuthnCeremonies#startAuthentication} needs. Built through
 * {@link #secondFactor} or {@link #passwordless}.
 *
 * @param kind             {@link CeremonyKind#SECOND_FACTOR} or {@link CeremonyKind#PASSWORDLESS}
 * @param bindingKey       the session id or sign-in transaction; only its digest is kept
 * @param userHandle       the account (second factor); absent for passwordless sign-in
 * @param allowed          the account's usable keys (second factor); empty for passwordless
 * @param userVerification UV requirement; always {@link UserVerification#REQUIRED} for
 *                         passwordless sign-in
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record AuthenticationStart(CeremonyKind kind,
                                  String bindingKey,
                                  Optional<UserHandle> userHandle,
                                  List<SecurityKeyCredential> allowed,
                                  UserVerification userVerification) {

  public AuthenticationStart {
    Objects.requireNonNull(kind, "kind must not be null");
    Objects.requireNonNull(bindingKey, "bindingKey must not be null");
    Objects.requireNonNull(userHandle, "userHandle must not be null");
    Objects.requireNonNull(allowed, "allowed must not be null");
    Objects.requireNonNull(userVerification, "userVerification must not be null");
    if (bindingKey.isBlank()) {
      throw new IllegalArgumentException("bindingKey must not be blank");
    }
    allowed = List.copyOf(allowed);
    if (kind == CeremonyKind.REGISTRATION || kind == CeremonyKind.ENROLMENT) {
      throw new IllegalArgumentException("use RegistrationStart for a registration");
    }
    if (kind != CeremonyKind.SECOND_FACTOR && kind != CeremonyKind.PASSWORDLESS) {
      // CeremonyKind moved to the core in S2b and gained STEP_UP and ENROLMENT; this spike API
      // runs only the two sign-in kinds - a step-up runs through DefaultWebAuthnCeremonyService.
      throw new IllegalArgumentException("the spike starts second-factor and passwordless sign-ins only");
    }
    if (kind == CeremonyKind.SECOND_FACTOR) {
      if (userHandle.isEmpty() || allowed.isEmpty()) {
        throw new IllegalArgumentException("a second factor needs the account and at least one key");
      }
      UserHandle owner = userHandle.get();
      if (allowed.stream().anyMatch(key -> !key.userHandle().equals(owner))) {
        throw new IllegalArgumentException("every allowed key must belong to the account");
      }
    } else {
      if (userHandle.isPresent() || !allowed.isEmpty()) {
        throw new IllegalArgumentException("a passwordless sign-in names no account and no keys");
      }
      if (userVerification != UserVerification.REQUIRED) {
        throw new IllegalArgumentException("a passwordless sign-in always requires user verification");
      }
    }
  }

  /**
   * The key as second factor after the password (Architecture 5.2).
   *
   * @param bindingKey       sign-in transaction or session
   * @param userHandle       the account whose password was accepted
   * @param keys             the account's usable keys
   * @param userVerification {@link UserVerification#REQUIRED} for roles with a key requirement
   * @return the request
   */
  public static AuthenticationStart secondFactor(String bindingKey, UserHandle userHandle,
                                                 List<SecurityKeyCredential> keys,
                                                 UserVerification userVerification) {
    return new AuthenticationStart(CeremonyKind.SECOND_FACTOR, bindingKey, Optional.of(userHandle),
        keys, userVerification);
  }

  /**
   * Passwordless sign-in with a discoverable credential (Architecture 5.3); user verification
   * is always required.
   *
   * @param bindingKey sign-in transaction or session
   * @return the request
   */
  public static AuthenticationStart passwordless(String bindingKey) {
    return new AuthenticationStart(CeremonyKind.PASSWORDLESS, bindingKey, Optional.empty(), List.of(),
        UserVerification.REQUIRED);
  }

  @Override
  public String toString() {
    return "AuthenticationStart[kind=" + kind + ", userHandle=" + userHandle
        + ", allowed=" + allowed.size() + ", userVerification=" + userVerification + "]";
  }
}
