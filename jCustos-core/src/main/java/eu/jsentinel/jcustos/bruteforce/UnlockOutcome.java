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

import java.util.Collections;
import java.util.EnumSet;
import java.util.Set;

/**
 * What {@link LoginAttemptAdministration#unlock} or
 * {@link LoginAttemptAdministration#unlockAddress} reset (SB07).
 *
 * @param tenant    tenant the unlock applied to; {@code null} becomes {@link TenantId#DEFAULT}
 * @param userName  canonical user name that was unlocked; empty for an address unlock
 * @param address   address bucket that was unlocked; empty for an account unlock
 * @param keysReset number of counters that held failures or a lockout and were reset; {@code 0}
 *                  when there was nothing to lift - the unlock still succeeded
 * @param paths     the sign-in paths whose counters were lifted (since 00.86.00, WebAuthn-6),
 *                  in declaration order; {@code null} becomes {@link SignInPath#PASSWORD} alone,
 *                  the one path a single {@link LoginAttemptPolicy} counted before. Never empty
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public record UnlockOutcome(TenantId tenant, String userName, String address, int keysReset,
                            Set<SignInPath> paths) {

  /** Validates the components. */
  public UnlockOutcome {
    tenant = tenant == null ? TenantId.DEFAULT : tenant;
    userName = userName == null ? "" : userName;
    address = address == null ? "" : address;
    if (keysReset < 0) {
      throw new IllegalArgumentException("keysReset must be >= 0");
    }
    if (paths == null) {
      paths = Set.of(SignInPath.PASSWORD);
    } else if (paths.isEmpty()) {
      throw new IllegalArgumentException("paths must not be empty");
    } else {
      paths = Collections.unmodifiableSet(EnumSet.copyOf(paths));
    }
  }

  /**
   * An unlock of the {@link SignInPath#PASSWORD password path} - the constructor of 00.84.30,
   * kept for source compatibility.
   *
   * @param tenant    tenant the unlock applied to
   * @param userName  canonical user name that was unlocked
   * @param address   address bucket that was unlocked
   * @param keysReset number of counters reset
   */
  public UnlockOutcome(TenantId tenant, String userName, String address, int keysReset) {
    this(tenant, userName, address, keysReset, Set.of(SignInPath.PASSWORD));
  }

  /**
   * An unlock of one sign-in path.
   *
   * @param tenant    tenant the unlock applied to
   * @param userName  canonical user name that was unlocked
   * @param address   address bucket that was unlocked
   * @param keysReset number of counters reset
   * @param path      the path whose counters were lifted; {@code null} means
   *                  {@link SignInPath#PASSWORD}
   * @return the outcome
   * @since 00.86.00
   */
  public static UnlockOutcome onPath(TenantId tenant, String userName, String address,
                                     int keysReset, SignInPath path) {
    return new UnlockOutcome(tenant, userName, address, keysReset,
        Set.of(path == null ? SignInPath.PASSWORD : path));
  }
}
