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

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * One lockout in force, as {@link LoginAttemptAdministration} reports it (SB07, CWE-645).
 *
 * <p>The record carries the key and the counter, never a password, a session id or any other
 * secret. The user name is the <em>canonical</em> one - the throttle key the policy counts on,
 * not the spelling a client typed.
 *
 * @param scope          which counter is locked; non-null
 * @param tenant         tenant of the key; {@code null} becomes {@link TenantId#DEFAULT}. The
 *                       in-memory policy keeps one set of counters for all tenants and reports
 *                       {@link TenantId#DEFAULT}
 * @param userName       canonical user name; empty for {@link Scope#ADDRESS}
 * @param address        client address, or the address bucket for {@link Scope#ADDRESS}; empty
 *                       for {@link Scope#ACCOUNT}
 * @param failedAttempts failures held against the key; not negative
 * @param lockedUntil    end of the lockout; non-null
 * @param lockoutLevel   how many times in a row the key has been locked - the step of the
 *                       progressive backoff of {@link InMemoryLoginAttemptPolicy}; {@code 0} when
 *                       the policy does not escalate ({@link StoreBackedLoginAttemptPolicy})
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public record LockoutInfo(Scope scope,
                          TenantId tenant,
                          String userName,
                          String address,
                          int failedAttempts,
                          Instant lockedUntil,
                          int lockoutLevel) {

  /**
   * The counter a lockout belongs to.
   *
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public enum Scope {
    /** The account across all client addresses - what refuses the rightful user everywhere. */
    ACCOUNT,
    /** One account from one client address. */
    ACCOUNT_AT_ADDRESS,
    /** One client address (or IPv6 prefix) across all accounts (JS-SEC-062). */
    ADDRESS
  }

  /** Validates the components. */
  public LockoutInfo {
    Objects.requireNonNull(scope, "scope");
    tenant = tenant == null ? TenantId.DEFAULT : tenant;
    userName = userName == null ? "" : userName;
    address = address == null ? "" : address;
    if (failedAttempts < 0) {
      throw new IllegalArgumentException("failedAttempts must be >= 0");
    }
    Objects.requireNonNull(lockedUntil, "lockedUntil");
    if (lockoutLevel < 0) {
      throw new IllegalArgumentException("lockoutLevel must be >= 0");
    }
  }

  /**
   * @param now the current instant; non-null
   * @return how long the lockout still lasts at {@code now}; zero once it has ended
   */
  public Duration remaining(Instant now) {
    Objects.requireNonNull(now, "now");
    return lockedUntil.isAfter(now) ? Duration.between(now, lockedUntil) : Duration.ZERO;
  }
}
