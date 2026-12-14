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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.util.Objects;

/**
 * Revokes every key of an account when its emergency enrolment link is redeemed
 * (Architecture-WebAuthn 8.2 of 00.86.00, S12): the holder of the link starts with no key at
 * all and has to register the keys the role demands - two for a hardware requirement - before
 * the role takes effect again. Sessions, remember-me and tokens are revoked by the change
 * listener of the redemption ({@code SECURITY_KEYS_RESET}).
 *
 * <p>An administrative reset removes the keys when the link is issued (Architecture 5.8); the
 * emergency link is issued on the host, without a second administrator, so its keys go only
 * when the link is actually redeemed.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface EmergencyKeyRevocation {

  /**
   * Revokes every key of the account at the RP ID.
   *
   * @param tenant  the account's tenant; non-null
   * @param subject the account; non-null
   * @param rpId    the RP ID of this instance; non-null
   * @return the number of keys revoked, or a short, secret-free description of why they could
   *     not be revoked - the redemption then fails closed
   */
  Result<Integer, String> revokeAll(TenantId tenant, SubjectId subject, String rpId);

  /**
   * The revocation over the key store ({@link WebAuthnCredentialStore#removeAllFor}).
   *
   * @param keys the key store; non-null
   * @return the revocation; a store that throws is reported as a failure
   */
  static EmergencyKeyRevocation over(WebAuthnCredentialStore keys) {
    Objects.requireNonNull(keys, "keys must not be null");
    return (tenant, subject, rpId) -> {
      try {
        return Result.success(keys.removeAllFor(tenant, subject, rpId));
      } catch (RuntimeException storeFailure) {
        return Result.failure(storeFailure.getClass().getName());
      }
    };
  }
}
