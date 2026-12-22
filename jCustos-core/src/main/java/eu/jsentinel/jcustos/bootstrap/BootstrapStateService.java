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
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

import java.time.Clock;

import static java.util.Objects.requireNonNull;

/**
 * Single source of truth for "is the system uninitialized?".
 * <p>
 * The system is considered initialized as soon as at least one
 * administrator account exists; the mere presence of non-admin users is
 * not enough.
 * <p>
 * <strong>Durable completion record (ER38, since 00.87.00).</strong> Built
 * with {@link #BootstrapStateService(AdministratorAccountStore, BootstrapMode,
 * BootstrapStateStore, TenantId, Clock)}, the service also keeps a
 * {@link BootstrapState} in the given {@link BootstrapStateStore}:
 * {@link #recordCompletion()} writes it once the initial administrator has
 * been created, and from then on {@link #bootstrapRequired()} stays
 * {@code false} even when no administrator is left (decision ER38-D2,
 * option a). Losing or deleting the last administrator therefore does not
 * re-open the token flow for whoever reaches the set-up first (CWE-284);
 * an operator re-opens it deliberately through
 * {@link StoreBackedBootstrapStateService#reset()}, which is audited.
 * Without a store, as built by
 * {@link #BootstrapStateService(AdministratorAccountStore, BootstrapMode)},
 * the service behaves as before: {@link #recordCompletion()} does nothing
 * and the administrator store alone decides.
 */
public final class BootstrapStateService implements BootstrapStateTracker {

  private final AdministratorAccountStore administratorStore;
  private final BootstrapMode mode;
  private final BootstrapStateStore stateStore;
  private final TenantId tenant;
  private final Clock clock;

  public BootstrapStateService(AdministratorAccountStore administratorStore, BootstrapMode mode) {
    this.administratorStore = administratorStore;
    this.mode = mode;
    this.stateStore = null;
    this.tenant = TenantId.DEFAULT;
    this.clock = Clock.systemUTC();
  }

  /**
   * Builds a service that also keeps and honours a durable completion record.
   * <p>
   * Experimental, like {@link BootstrapStateTracker}: {@link ExperimentalJCustosApi}
   * targets types, methods and fields only and cannot be placed on a
   * constructor, so this note is the marker.
   *
   * @param administratorStore administrator accounts; non-null
   * @param mode               bootstrap mode; non-null
   * @param stateStore         durable bootstrap state, for example
   *                           {@code EclipseStoreJCustosStorage.bootstrapStateStore()};
   *                           non-null
   * @param tenant             tenant scope of the record; {@code null} becomes
   *                           {@link TenantId#DEFAULT}
   * @param clock              time source for the completion instant; non-null
   * @since 00.87.00
   */
  public BootstrapStateService(AdministratorAccountStore administratorStore,
                               BootstrapMode mode,
                               BootstrapStateStore stateStore,
                               TenantId tenant,
                               Clock clock) {
    this.administratorStore = requireNonNull(administratorStore, "administratorStore must not be null");
    this.mode = requireNonNull(mode, "mode must not be null");
    this.stateStore = requireNonNull(stateStore, "stateStore must not be null");
    this.tenant = tenant == null ? TenantId.DEFAULT : tenant;
    this.clock = requireNonNull(clock, "clock must not be null");
  }

  /**
   * @return {@code true} when the mode is not {@link BootstrapMode#DISABLED},
   *         no administrator exists and, when a {@link BootstrapStateStore}
   *         is configured, no completion has been recorded for the tenant
   */
  @Override
  public boolean bootstrapRequired() {
    return mode != BootstrapMode.DISABLED
        && !administratorStore.hasAnyAdministrator()
        && !completionRecorded();
  }

  /**
   * @return {@code true} when at least one administrator account exists.
   *         Independent of the configured {@link BootstrapMode} and of the
   *         completion record.
   */
  @Override
  public boolean hasAdministrator() {
    return administratorStore.hasAnyAdministrator();
  }

  @Override
  public BootstrapMode mode() {
    return mode;
  }

  /**
   * Writes the completion record for the tenant when a
   * {@link BootstrapStateStore} is configured and none exists yet; the
   * instant of the first completion is kept. Without a store, does nothing.
   *
   * @since 00.87.00
   */
  @Override
  @ExperimentalJCustosApi
  public void recordCompletion() {
    if (stateStore == null || completionRecorded()) {
      return;
    }
    stateStore.save(BootstrapState.completed(tenant, clock.instant()));
  }

  /**
   * @return {@code true} when a {@link BootstrapStateStore} is configured and
   *         holds a completed {@link BootstrapState} for the tenant
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public boolean completionRecorded() {
    return stateStore != null
        && stateStore.find(tenant).map(BootstrapState::adminCreated).orElse(false);
  }
}
