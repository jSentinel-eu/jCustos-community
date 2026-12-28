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

import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

import java.time.Instant;
import java.util.Objects;

/**
 * Adapter-neutral input to a {@link LoginAttemptPolicy} decision.
 * <p>
 * The username and client address are normalised before throttling — the
 * caller is expected to pass them as-is; the policy applies its
 * {@link eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer} to the
 * username and trims and lower-cases the client address, so identical
 * user / client pairs collapse into the same counter. The address counter
 * of {@link LoginAttemptLimits#perAddress()} counts the address's bucket
 * instead: an IPv6 address per prefix, an IPv4 address exactly
 * ({@link LoginAttemptLimits.AddressLimit#bucketOf(String)}). Pass the IP
 * literal - as {@code InetAddress.getHostAddress()} or a
 * {@code ClientAddressResolver} renders it -, not a socket address with a
 * leading slash.
 * <p>
 * <strong>Tenant (SC008, CWE-307, CWE-639, since 00.87.00).</strong> The
 * account and (account, address) counters of the shipped policies are keyed on
 * {@link #tenant()} as well: two accounts of the same user name in two
 * tenants count apart, so a success in one tenant does not clear the failures
 * of the other, and failures in one tenant do not lock the other. The address
 * counter stays shared across tenants - an address belongs to no tenant.
 * {@link SignInPathPolicies} sets the tenant of the account it is given; a
 * caller of a policy outside of it passes the tenant itself. The constructor
 * and the factory without a tenant keep {@link TenantId#DEFAULT}, the
 * behaviour before 00.87.00.
 *
 * <p>
 * <strong>Without a user name (SL010, CWE-645, since 00.87.00).</strong> A
 * {@code null}, blank or canonically empty user name is throttled, not exempt:
 * the shipped policies count such an attempt on the (empty name, client address)
 * pair and on the address counter only, never on a user-name counter, so
 * nameless attempts from different addresses count apart. Without a user name
 * and without a client address every such attempt shares one counter. A caller
 * with an identifier of its own - a device id, a key id - passes it as the user
 * name to be throttled per identifier.
 *
 * @param username      the username being attempted; may be {@code null}
 *                      if not yet known (e.g. raw form submission); without
 *                      it only the client address is counted
 * @param clientAddress the remote client address as observed by the
 *                      adapter; may be {@code null} if unavailable
 * @param sessionId     session identifier, or {@code null} if there is no
 *                      session yet
 * @param timestamp     when the attempt is observed; defaults to "now"
 *                      via {@link #now(String, String, String)}
 * @param tenant        tenant of the account; {@code null} becomes
 *                      {@link TenantId#DEFAULT} (since 00.87.00)
 */
public record LoginAttemptContext(
    String username,
    String clientAddress,
    String sessionId,
    Instant timestamp,
    TenantId tenant
) {

  /**
   * Validates the timestamp and maps a {@code null} tenant to {@link TenantId#DEFAULT}.
   */
  public LoginAttemptContext {
    Objects.requireNonNull(timestamp, "timestamp");
    tenant = tenant == null ? TenantId.DEFAULT : tenant;
  }

  /**
   * Context in {@link TenantId#DEFAULT} - the shape before 00.87.00.
   *
   * @param username      the username being attempted; may be {@code null}
   * @param clientAddress the remote client address; may be {@code null}
   * @param sessionId     session identifier; may be {@code null}
   * @param timestamp     when the attempt is observed; non-null
   */
  public LoginAttemptContext(String username, String clientAddress, String sessionId,
                             Instant timestamp) {
    this(username, clientAddress, sessionId, timestamp, TenantId.DEFAULT);
  }

  /**
   * Factory for the common case — the policy supplies the timestamp.
   *
   * @param username      attempted username (may be {@code null} for
   *                      anonymous flows; then only the client address is
   *                      counted, and without either all such attempts share
   *                      one counter - see the type description, SL010)
   * @param clientAddress remote client address (may be {@code null})
   * @param sessionId     bound session id, if available (may be {@code null})
   * @return a context in {@link TenantId#DEFAULT} with {@link Instant#now()} as the timestamp
   */
  public static LoginAttemptContext now(String username, String clientAddress, String sessionId) {
    return new LoginAttemptContext(username, clientAddress, sessionId, Instant.now());
  }

  /**
   * Factory for the common case in a tenant (SC008).
   *
   * @param tenant        tenant of the account; {@code null} means {@link TenantId#DEFAULT}
   * @param username      attempted username (may be {@code null})
   * @param clientAddress remote client address (may be {@code null})
   * @param sessionId     bound session id, if available (may be {@code null})
   * @return a context in {@code tenant} with {@link Instant#now()} as the timestamp
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static LoginAttemptContext now(TenantId tenant, String username, String clientAddress,
                                        String sessionId) {
    return new LoginAttemptContext(username, clientAddress, sessionId, Instant.now(), tenant);
  }

  /**
   * @param other tenant of the account; {@code null} means {@link TenantId#DEFAULT}
   * @return this context in {@code other}; {@code this} when it already is in it
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public LoginAttemptContext withTenant(TenantId other) {
    TenantId effective = other == null ? TenantId.DEFAULT : other;
    return effective.equals(tenant)
        ? this
        : new LoginAttemptContext(username, clientAddress, sessionId, timestamp, effective);
  }

  /**
   * The text form with the {@link SessionRef} of the session id instead of the id (SC058,
   * JS-SEC-117, CWE-532): the session id of a login attempt may be the live session cookie.
   *
   * @return {@code LoginAttemptContext[username=..., clientAddress=..., sessionRef=..., ...]}
   * @since 00.87.00
   */
  @Override
  public String toString() {
    return "LoginAttemptContext[username=" + username + ", clientAddress=" + clientAddress
        + ", sessionRef=" + SessionRef.ofNullable(sessionId) + ", timestamp=" + timestamp
        + ", tenant=" + tenant + "]";
  }
}
