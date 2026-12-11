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
package eu.jsentinel.jcustos.authorization.api.roles;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.slf4j.Logger;

import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.function.Function;
import java.util.function.LongSupplier;

import static java.util.Objects.requireNonNull;

/**
 * {@link AuthorizationService} that looks roles up in a
 * {@link RoleAssignmentStore}.
 * <p>
 * Generic over the application's user type {@code U}; constructors
 * take resolver functions that map a user to its {@link SubjectId}
 * and tenant. Single-tenant applications use the two-arg
 * constructor and every lookup runs against
 * {@link TenantId#DEFAULT}.
 *
 * <p>Multi-tenant applications use the three-argument constructor. A tenant
 * the resolver cannot establish ({@code null}) yields no roles at all since
 * 00.85.00 (SB69, CWE-1188); until then the lookup fell back to
 * {@link TenantId#DEFAULT} and handed the subject the roles stored without a
 * tenant.
 *
 * <p>Such a lookup is reported as a WARN line {@code roles/tenant-unresolved}:
 * the first occurrence at once, further ones at most once per
 * {@link #TENANT_UNRESOLVED_WARNING_INTERVAL}, with the number of occurrences
 * that were not logged in between (exit review RF03 of 00.85.00, CWE-779).
 * The lookup runs on every authorisation check, so one line per lookup would
 * let a single session drive the log at request rate.
 *
 * <p>Permissions stay at the {@link AuthorizationService} default
 * (empty) — applications that want store-backed permissions wrap
 * this service with a {@code PermissionAuthorizationService} that
 * additionally consults a
 * {@link eu.jsentinel.jcustos.authorization.api.permissions.RolePermissionMapping}.
 *
 * @param <U> application user type
 */
@ExperimentalJCustosApi
public final class StoreBackedRoleAuthorizationService<U>
    implements AuthorizationService<U>, HasLogger {

  /**
   * Minimum time between two {@code roles/tenant-unresolved} lines of one
   * service: one minute. Occurrences within it are counted and named by the
   * next line.
   *
   * @since 00.85.00
   */
  public static final Duration TENANT_UNRESOLVED_WARNING_INTERVAL = Duration.ofMinutes(1);

  private static final String TENANT_UNRESOLVED_CODE = "roles/tenant-unresolved";
  private static final String TENANT_UNRESOLVED_DETAIL =
      "the tenant resolver returned no tenant; the subject receives no roles";

  private final RoleAssignmentStore store;
  private final Function<U, SubjectId> subjectIdResolver;
  private final Function<U, TenantId> tenantResolver;
  /** Test hook; {@code null} means the {@link HasLogger} default. */
  private final Logger logger;
  private final LongSupplier nanoTime;
  private final Object warningLock = new Object();
  // Guarded by warningLock.
  private boolean everWarned;
  private long lastWarnedAt;
  private long suppressedSinceLastWarning;

  /**
   * Single-tenant constructor. Every lookup runs against
   * {@link TenantId#DEFAULT}.
   *
   * @param store             role-assignment store; non-null
   * @param subjectIdResolver maps a user to its {@code SubjectId};
   *                          non-null
   */
  public StoreBackedRoleAuthorizationService(RoleAssignmentStore store,
                                             Function<U, SubjectId> subjectIdResolver) {
    this(store, subjectIdResolver, u -> TenantId.DEFAULT);
  }

  /**
   * Multi-tenant constructor.
   *
   * @param store             role-assignment store; non-null
   * @param subjectIdResolver maps a user to its {@code SubjectId};
   *                          non-null
   * @param tenantResolver    maps a user to its {@code TenantId};
   *                          non-null; may return {@code null} for a
   *                          tenant that cannot be established, which
   *                          yields no roles and a rate-limited WARN
   *                          line (SB69, RF03) - it is never looked up under
   *                          {@link TenantId#DEFAULT}. A resolver that
   *                          returns {@code DEFAULT} explicitly is looked
   *                          up under {@code DEFAULT}.
   */
  public StoreBackedRoleAuthorizationService(RoleAssignmentStore store,
                                             Function<U, SubjectId> subjectIdResolver,
                                             Function<U, TenantId> tenantResolver) {
    this(store, subjectIdResolver, tenantResolver, null, System::nanoTime);
  }

  /**
   * Test constructor: a logger to record the warnings and a clock for the
   * warning interval.
   *
   * @param logger   the logger of the warnings; {@code null} for the
   *                 {@link HasLogger} default
   * @param nanoTime monotonic clock in nanoseconds; non-null
   */
  StoreBackedRoleAuthorizationService(RoleAssignmentStore store,
                                      Function<U, SubjectId> subjectIdResolver,
                                      Function<U, TenantId> tenantResolver,
                                      Logger logger,
                                      LongSupplier nanoTime) {
    this.logger = logger;
    this.nanoTime = requireNonNull(nanoTime, "nanoTime must not be null");
    this.store = requireNonNull(store, "store must not be null");
    this.subjectIdResolver = requireNonNull(subjectIdResolver,
        "subjectIdResolver must not be null");
    this.tenantResolver = requireNonNull(tenantResolver,
        "tenantResolver must not be null");
  }

  @Override
  public HasRoles rolesFor(U subject) {
    requireNonNull(subject, "subject must not be null");
    SubjectId subjectId = requireNonNull(
        subjectIdResolver.apply(subject),
        "subjectIdResolver must not return null");
    TenantId tenant = tenantResolver.apply(subject);
    if (tenant == null) {
      // SB69 (CWE-1188): an unknown tenant must not inherit the roles stored under DEFAULT
      warnTenantUnresolved();
      return () -> List.of();
    }
    Set<RoleName> roles = store.findRoles(new RoleAssignmentKey(tenant, subjectId));
    List<RoleName> copy = List.copyOf(roles);
    return () -> copy;
  }

  @Override
  public Logger logger() {
    return logger != null ? logger : HasLogger.super.logger();
  }

  /**
   * RF03 (CWE-779): writes the {@code roles/tenant-unresolved} line at most
   * once per {@link #TENANT_UNRESOLVED_WARNING_INTERVAL}; occurrences within
   * the interval are counted and named by the next line.
   */
  private void warnTenantUnresolved() {
    long notLogged;
    synchronized (warningLock) {
      long now = nanoTime.getAsLong();
      if (everWarned && now - lastWarnedAt < TENANT_UNRESOLVED_WARNING_INTERVAL.toNanos()) {
        suppressedSinceLastWarning++;
        return;
      }
      notLogged = suppressedSinceLastWarning;
      suppressedSinceLastWarning = 0;
      everWarned = true;
      lastWarnedAt = now;
    }
    if (notLogged == 0) {
      logger().warn("{}: {}", TENANT_UNRESOLVED_CODE, TENANT_UNRESOLVED_DETAIL);
    } else {
      logger().warn("{}: {} ({} further occurrences within {} were not logged)",
          TENANT_UNRESOLVED_CODE, TENANT_UNRESOLVED_DETAIL, notLogged,
          TENANT_UNRESOLVED_WARNING_INTERVAL);
    }
  }
}
