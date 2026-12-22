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

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.BootstrapStateReset;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

import java.time.Clock;

import static java.util.Objects.requireNonNull;

/**
 * Bootstrap-state service backed by a {@link BootstrapStateStore}.
 * <p>
 * Where {@link BootstrapStateService} derives "is the
 * system uninitialized?" from
 * {@link AdministratorAccountStore#hasAnyAdministrator()}, this
 * variant treats the bootstrap fact as a first-class persistent
 * record (with completion instant and tenant scope). The transition
 * from "required" → "completed" is recorded by
 * {@link #markCompleted()} and is idempotent.
 *
 * <p>Bound to one {@link TenantId} + {@link BootstrapMode} at
 * construction. Multi-tenant deployments instantiate one service
 * per tenant.
 *
 * <p>Since 00.87.00 the service implements {@link BootstrapStateTracker}
 * (ER38): {@link BootstrapStartup#initializeIfRequired} and
 * {@link InitialAdminBootstrapService} accept it, and the latter records the
 * completion through {@link #recordCompletion()} as soon as the initial
 * administrator has been created. To keep the administrator store in the
 * decision as well, use
 * {@link BootstrapStateService#BootstrapStateService(AdministratorAccountStore,
 * BootstrapMode, BootstrapStateStore, TenantId, Clock)} on the same store;
 * that is also the service to start an installation with that was set up
 * before 00.87.00, because only it writes the missing record for existing
 * administrators.
 */
@ExperimentalJCustosApi
public final class StoreBackedBootstrapStateService implements BootstrapStateTracker, HasLogger {

  private final BootstrapStateStore store;
  private final TenantId tenant;
  private final BootstrapMode mode;
  private final Clock clock;

  /**
   * Convenience constructor: binds to {@link TenantId#DEFAULT},
   * {@link BootstrapMode#TRANSIENT_CONSOLE} and the system clock.
   *
   * @param store backing bootstrap-state store; non-null
   */
  public StoreBackedBootstrapStateService(BootstrapStateStore store) {
    this(store, TenantId.DEFAULT, BootstrapMode.TRANSIENT_CONSOLE, Clock.systemUTC());
  }

  /**
   * Full constructor.
   *
   * @param store  backing bootstrap-state store; non-null
   * @param tenant tenant scope; {@code null} becomes
   *               {@link TenantId#DEFAULT}
   * @param mode   bootstrap mode; non-null. When set to
   *               {@link BootstrapMode#DISABLED}, {@link #bootstrapRequired()}
   *               always returns {@code false}
   * @param clock  time source for the completion instant; non-null
   */
  public StoreBackedBootstrapStateService(BootstrapStateStore store,
                                          TenantId tenant,
                                          BootstrapMode mode,
                                          Clock clock) {
    this.store = requireNonNull(store, "store must not be null");
    this.tenant = tenant == null ? TenantId.DEFAULT : tenant;
    this.mode = requireNonNull(mode, "mode must not be null");
    this.clock = requireNonNull(clock, "clock must not be null");
  }

  /**
   * @return {@code true} when bootstrap is still required, i.e.
   *         the mode is not {@link BootstrapMode#DISABLED} and no
   *         completion has been recorded for the configured tenant
   */
  @Override
  public boolean bootstrapRequired() {
    if (mode == BootstrapMode.DISABLED) {
      return false;
    }
    return !hasAdministrator();
  }

  /**
   * Reports the completion record, not the administrator accounts: an
   * installation set up before the record existed has administrators but
   * answers {@code false} here. {@link BootstrapStartup} therefore does not
   * write the record for it; start such an installation through
   * {@link BootstrapStateService} built with the same store, or call
   * {@link #markCompleted()} once (see {@link BootstrapStartup}).
   *
   * @return {@code true} when a completion record exists for the
   *         configured tenant. Independent of {@link BootstrapMode}
   */
  @Override
  public boolean hasAdministrator() {
    return store.find(tenant)
        .map(BootstrapState::adminCreated)
        .orElse(false);
  }

  /**
   * Returns the persisted bootstrap state for the configured tenant.
   * Absent records are reported as
   * {@link BootstrapState#required(TenantId) required}.
   *
   * @return current state
   */
  public BootstrapState state() {
    return store.find(tenant).orElseGet(() -> BootstrapState.required(tenant));
  }

  /**
   * Records the completion of the initial-admin bootstrap for the
   * configured tenant at the current clock instant. Idempotent:
   * already-completed states are kept as-is so the completion
   * instant of the first transition is preserved.
   *
   * @return the persisted state after the call
   */
  public BootstrapState markCompleted() {
    BootstrapState current = state();
    if (current.adminCreated()) {
      return current;
    }
    BootstrapState completed = BootstrapState.completed(tenant, clock.instant());
    store.save(completed);
    return completed;
  }

  /**
   * {@link BootstrapStateTracker} view of {@link #markCompleted()}: records
   * the completion, keeping the instant of the first one.
   *
   * @since 00.87.00
   */
  @Override
  public void recordCompletion() {
    markCompleted();
  }

  /**
   * Removes any recorded completion for the configured tenant, which
   * re-opens the initial-administrator set-up for it. Intended as a
   * deliberate operator step (recovery flows) and for tests; never expose
   * it to end users.
   * <p>
   * Since 00.87.00 every call publishes a
   * {@link BootstrapStateReset} through the configured
   * {@link JCustosAuditService} and logs a warning, whether or not a record
   * existed (ER38, decision ER38-D3). A failing audit sink does not stop the
   * reset; the warning is written regardless.
   *
   * @return {@code true} when a record was removed
   */
  public boolean reset() {
    boolean removed = store.delete(tenant);
    logger().warn("Bootstrap state of tenant '{}' was reset (record removed: {}); "
            + "the initial-administrator set-up is open again for this tenant.",
        tenant.value(), removed);
    JCustosAuditService sink = JCustosServiceResolver.securityAuditService();
    try {
      sink.publish(new BootstrapStateReset(clock.instant(), tenant.value(), removed));
    } catch (RuntimeException e) {
      // never block the reset because the audit sink failed
      logger().warn("Publishing BootstrapStateReset for tenant '{}' failed", tenant.value(), e);
    }
    return removed;
  }

  /**
   * @return the {@link BootstrapMode} this service was configured
   *         with
   */
  @Override
  public BootstrapMode mode() {
    return mode;
  }

  /**
   * @return the {@link TenantId} this service is bound to
   */
  public TenantId tenant() {
    return tenant;
  }
}
