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
package eu.jsentinel.jcustos.bootstrap;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * Shared contract of the bootstrap-state services: answers "is the initial
 * administrator still to be created?" and takes the record that it has been.
 * <p>
 * {@link BootstrapStartup#initializeIfRequired} and
 * {@link InitialAdminBootstrapService} accept any implementation (ER38).
 * jCustos ships two:
 * <ul>
 *   <li>{@link BootstrapStateService} derives the answer from
 *       {@link AdministratorAccountStore#hasAnyAdministrator()}; given a
 *       {@link BootstrapStateStore}, it also keeps a durable completion
 *       record and honours it, so that losing the last administrator does not
 *       re-open the set-up.</li>
 *   <li>{@link StoreBackedBootstrapStateService} answers from the durable
 *       {@link BootstrapState} of one tenant alone.</li>
 * </ul>
 * <p>
 * Implementations must be thread-safe.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public interface BootstrapStateTracker {

  /**
   * @return {@code true} while the initial-administrator set-up is still
   *         open: the mode is not {@link BootstrapMode#DISABLED} and the
   *         implementation knows of no completed set-up
   */
  boolean bootstrapRequired();

  /**
   * @return {@code true} when the implementation counts an administrator as
   *         present. Independent of the configured {@link BootstrapMode}
   */
  boolean hasAdministrator();

  /**
   * @return the configured {@link BootstrapMode}
   */
  BootstrapMode mode();

  /**
   * Records that the initial administrator has been created.
   * {@link InitialAdminBootstrapService} calls this once, right after the
   * administrator was persisted and before the bootstrap token is
   * invalidated. Must be idempotent: a second call keeps the first record.
   * An implementation without a durable record may do nothing.
   *
   * @throws RuntimeException when the record cannot be written; the caller
   *                          keeps the set-up closed regardless
   */
  void recordCompletion();
}
