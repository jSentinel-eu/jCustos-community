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
package eu.jsentinel.jcustos.bruteforce;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

/**
 * What {@link LoginAttemptAdministration#unlock} or
 * {@link LoginAttemptAdministration#unlockAddress} reset (SB07).
 *
 * @param tenant    tenant the unlock applied to; {@code null} becomes {@link TenantId#DEFAULT}
 * @param userName  canonical user name that was unlocked; empty for an address unlock
 * @param address   address bucket that was unlocked; empty for an account unlock
 * @param keysReset number of counters that held failures or a lockout and were reset; {@code 0}
 *                  when there was nothing to lift - the unlock still succeeded
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public record UnlockOutcome(TenantId tenant, String userName, String address, int keysReset) {

  /** Validates the components. */
  public UnlockOutcome {
    tenant = tenant == null ? TenantId.DEFAULT : tenant;
    userName = userName == null ? "" : userName;
    address = address == null ? "" : address;
    if (keysReset < 0) {
      throw new IllegalArgumentException("keysReset must be >= 0");
    }
  }
}
