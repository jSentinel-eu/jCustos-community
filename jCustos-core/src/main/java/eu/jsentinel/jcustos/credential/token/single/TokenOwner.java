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
package eu.jsentinel.jcustos.credential.token.single;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

import java.util.Objects;

/**
 * Whom a single-use token belongs to (ER07-B): a key within a tenant. Two owners with the same
 * key in different tenants are different owners - issuing for one never retires the tokens of
 * the other.
 *
 * <p>The key is whatever identifies the owner for the purpose: the canonical user name for the
 * reset of the credential store, the subject id for the account lifecycle, the digest of the
 * session binding for a WebAuthn ceremony. It must already be canonical; the store compares it
 * as it is.</p>
 *
 * @param tenant the owner's tenant; {@link TenantId#DEFAULT} for single-tenant installations
 * @param key    non-blank key of the owner within the tenant
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record TokenOwner(TenantId tenant, String key) {

  /**
   * Validates the components.
   *
   * @param tenant the owner's tenant
   * @param key    the owner's key
   */
  public TokenOwner {
    Objects.requireNonNull(tenant, "tenant");
    Objects.requireNonNull(key, "key");
    if (key.isBlank()) {
      throw new IllegalArgumentException("key must not be blank");
    }
  }

  /**
   * An owner in the {@link TenantId#DEFAULT default} tenant.
   *
   * @param key non-blank key of the owner
   * @return the owner
   */
  public static TokenOwner of(String key) {
    return new TokenOwner(TenantId.DEFAULT, key);
  }
}
