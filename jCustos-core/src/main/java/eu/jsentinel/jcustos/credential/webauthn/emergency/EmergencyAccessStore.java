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
package eu.jsentinel.jcustos.credential.webauthn.emergency;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.abuse.AttemptOutcome;

import java.time.Instant;
import java.util.Optional;

/**
 * Storage of the emergency access (Architecture-WebAuthn 8.2 of 00.86.00): the PUK record of
 * each tenant and the attempt counter of each tenant and host.
 *
 * <p><strong>Contract.</strong></p>
 * <ul>
 *   <li>{@link #installPuk} stores a tenant's first PUK only when none exists, and
 *       {@link #replacePuk} replaces it only when the stored record still equals the expected
 *       one - both atomically, so that of two concurrent set-ups, and of two concurrent uses of
 *       the same PUK, exactly one succeeds. No operation removes a PUK: a lost PUK can only be
 *       replaced at the level of the data store (operations manual).</li>
 *   <li>{@link #admitAttempt} and {@link #recordOutcome} apply
 *       {@link EmergencyAttemptCounter#admit} and {@link EmergencyAttemptCounter#after}
 *       atomically per tenant and host, so that concurrent attempts never exceed the limit.</li>
 *   <li>The data lives in the application's data store, beside configuration and keys, so that
 *       the host command and the application see the same PUK and the same counters; it
 *       survives a restart (the in-memory store is meant for tests and single-process
 *       demonstrations only).</li>
 *   <li>A failing store throws; the host command then refuses (fail closed).</li>
 * </ul>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public interface EmergencyAccessStore {

  /**
   * @param tenant the tenant; non-null
   * @return the tenant's PUK record, empty when none was set up
   */
  Optional<EmergencyPukRecord> findPuk(TenantId tenant);

  /**
   * Stores the first PUK of a tenant.
   *
   * @param fresh the record, generation 1; non-null
   * @return {@code true} when it was stored; {@code false} when the tenant already has a PUK
   *     (nothing changed)
   * @throws IllegalArgumentException when {@code fresh} is not of generation 1
   */
  boolean installPuk(EmergencyPukRecord fresh);

  /**
   * Replaces a tenant's PUK record by compare-and-set.
   *
   * @param expected the record the caller read; non-null
   * @param fresh    its successor ({@link EmergencyPukRecord#next}); non-null
   * @return {@code true} when the stored record equalled {@code expected} and was replaced;
   *     {@code false} otherwise (nothing changed)
   * @throws IllegalArgumentException when {@code fresh} is not the next generation of
   *                                  {@code expected} of the same tenant
   */
  boolean replacePuk(EmergencyPukRecord expected, EmergencyPukRecord fresh);

  /**
   * Judges and counts one attempt of the emergency access on a host
   * ({@link EmergencyAttemptCounter#admit}).
   *
   * @param tenant the tenant; non-null
   * @param host   the host; see {@link EmergencyAttemptCounter#requireHost}
   * @param now    the instant of the attempt; non-null
   * @param limit  the limit; non-null
   * @return the verdict
   */
  EmergencyAttemptDecision admitAttempt(TenantId tenant, String host, Instant now,
                                        EmergencyAttemptLimit limit);

  /**
   * Records the outcome of an admitted attempt ({@link EmergencyAttemptCounter#after}).
   *
   * @param tenant  the tenant; non-null
   * @param host    the host; see {@link EmergencyAttemptCounter#requireHost}
   * @param outcome whether the PUK was correct; non-null
   * @param now     the instant of the outcome; non-null
   * @param limit   the limit; non-null
   */
  void recordOutcome(TenantId tenant, String host, AttemptOutcome outcome, Instant now,
                     EmergencyAttemptLimit limit);

  /**
   * @param tenant the tenant; non-null
   * @param host   the host; non-null
   * @return the stored counter, empty when the host has made no attempt
   */
  Optional<EmergencyAttemptCounter> counter(TenantId tenant, String host);

  /**
   * Checks the arguments of {@link #replacePuk}; for implementations.
   *
   * @param expected the expected record; non-null
   * @param fresh    the successor; non-null
   * @throws IllegalArgumentException when {@code fresh} does not succeed {@code expected}
   */
  static void requireSuccessor(EmergencyPukRecord expected, EmergencyPukRecord fresh) {
    if (!fresh.tenant().equals(expected.tenant())
        || fresh.generation() != expected.generation() + 1L) {
      throw new IllegalArgumentException("the fresh PUK record must be the next generation of "
          + "the expected one, for the same tenant");
    }
  }

  /**
   * Checks the argument of {@link #installPuk}; for implementations.
   *
   * @param fresh the first record; non-null
   * @throws IllegalArgumentException when it is not of generation 1
   */
  static void requireFirst(EmergencyPukRecord fresh) {
    if (fresh.generation() != 1) {
      throw new IllegalArgumentException("the first PUK record has generation 1");
    }
  }
}
