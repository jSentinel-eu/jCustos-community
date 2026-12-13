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
import eu.jsentinel.jcustos.logout.SubjectId;

import java.util.Objects;

/**
 * Everything {@link WebAuthnCeremonyService#startAuthentication} needs (Architecture 4.1): a
 * second factor after the password, a passwordless sign-in, or a step-up in a signed-in
 * session.
 *
 * <p>The user-verification requirement of a second factor and of a passwordless sign-in follows
 * from the account's rule and is decided by the service (passwordless always requires it,
 * Architecture 6.2). A step-up names its own requirement, because the protected action decides
 * it.</p>
 *
 * <p>Deviation from the sketch in Architecture 4.1: {@link StepUp} carries the
 * {@link UserVerification} requirement instead of a {@code StepUpRequirement}, which work
 * package S5a introduces; the freshness check of a step-up belongs to the step-up service, not
 * to the ceremony.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public sealed interface AuthenticationRequest
    permits AuthenticationRequest.SecondFactor, AuthenticationRequest.Passwordless,
            AuthenticationRequest.StepUp {

  /** @return the tenant the sign-in takes place in */
  TenantId tenant();

  /** @return the session or transaction the ceremony is bound to */
  CeremonyBinding binding();

  /** @return the ceremony kind of the request */
  CeremonyKind kind();

  /**
   * The key as second factor, after the password of {@code subject} was verified.
   *
   * @param tenant  the tenant; non-null
   * @param subject the account whose password was verified; non-null
   * @param binding the sign-in transaction or pre-authentication session; non-null
   */
  record SecondFactor(TenantId tenant, SubjectId subject, CeremonyBinding binding)
      implements AuthenticationRequest {
    /** Validates the components. */
    public SecondFactor {
      Objects.requireNonNull(tenant, "tenant must not be null");
      Objects.requireNonNull(subject, "subject must not be null");
      Objects.requireNonNull(binding, "binding must not be null");
    }

    @Override
    public CeremonyKind kind() {
      return CeremonyKind.SECOND_FACTOR;
    }
  }

  /**
   * A sign-in with a discoverable key only: the key names the account (Architecture 5.3).
   *
   * @param tenant  the tenant; non-null
   * @param binding the sign-in transaction or pre-authentication session; non-null
   */
  record Passwordless(TenantId tenant, CeremonyBinding binding) implements AuthenticationRequest {
    /** Validates the components. */
    public Passwordless {
      Objects.requireNonNull(tenant, "tenant must not be null");
      Objects.requireNonNull(binding, "binding must not be null");
    }

    @Override
    public CeremonyKind kind() {
      return CeremonyKind.PASSWORDLESS;
    }
  }

  /**
   * A fresh proof with a key of the signed-in account (Architecture 5.4).
   *
   * @param tenant           the tenant; non-null
   * @param subject          the signed-in account; non-null
   * @param binding          the session; non-null
   * @param userVerification what the protected action requires; non-null
   */
  record StepUp(TenantId tenant, SubjectId subject, CeremonyBinding binding,
                UserVerification userVerification) implements AuthenticationRequest {
    /** Validates the components. */
    public StepUp {
      Objects.requireNonNull(tenant, "tenant must not be null");
      Objects.requireNonNull(subject, "subject must not be null");
      Objects.requireNonNull(binding, "binding must not be null");
      Objects.requireNonNull(userVerification, "userVerification must not be null");
    }

    @Override
    public CeremonyKind kind() {
      return CeremonyKind.STEP_UP;
    }
  }
}
