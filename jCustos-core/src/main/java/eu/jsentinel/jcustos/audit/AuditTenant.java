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
package eu.jsentinel.jcustos.audit;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * Carries the tenant the current thread publishes audit records for (SC022, CWE-668), so that a
 * consumer behind {@link JCustosAuditService#publish(AuditEvent)} can tell which tenant a record
 * belongs to, although neither that method nor {@link AuditEvent} carries one.
 * <p>
 * The consumer this was built for is the multi-factor audit bus bridge of {@code jCustos-events}
 * ({@code MultiFactorAuditBusBridge}): the security flows publish through the one process-wide
 * {@code JCustosServiceResolver.securityAuditService()}, and the bridge must put each bus event
 * under the tenant of the account it is about - not under the single tenant it was installed for.
 * Every producer of a {@link MultiFactorAuditEvent} that knows its tenant therefore publishes
 * inside {@link #run(TenantId, Runnable)} (or an {@link #open(TenantId) open} scope) for that
 * tenant: the security-key, recovery-code, enrolment-link, TOTP, step-up and role-withholding
 * services of {@code jCustos-core}, the WebAuthn ceremony service, the REST and Vaadin second
 * factor sign-in and the emergency access command, and in the enterprise edition the OAuth 2.1
 * authorisation server. A host may also open a scope around a request whose tenant it knows; a
 * producer's own scope nests inside and wins.
 * <p>
 * Outside a scope {@link #current()} is empty and no tenant is invented. The records of the
 * federated step-up callbacks ({@code StepUpSatisfied} from the OIDC bridge,
 * {@code FederatedStepUpSubjectMismatch}) are raised without one unless the host opens a scope.
 * A single-tenant bridge cannot tell such an unscoped record from one of its own tenant and
 * forwards it under its tenant; only the multi-tenant bridge drops and reports it.
 * <p>
 * The audit services themselves do not read the tenant: a
 * {@link StoreBackedJCustosAuditService} keeps appending under the tenant it is bound to.
 * <p>
 * A thread-local and not a {@code ScopedValue}, for the same reason as {@link AuditCorrelation}:
 * the Vaadin and REST paths do not use structured concurrency, and a host's request scope is
 * opened and closed in separate callbacks. Scopes nest; closing one restores the tenant that was
 * current when it was opened. A scope must be closed on the thread that opened it, in a
 * {@code finally} block or through try-with-resources. {@code JCustosServiceResolver.resetAll()}
 * ends every scope of the calling thread ({@link #resetCurrentThread()}).
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class AuditTenant {

  /** Key of the WARN line logged when a scope is closed on a foreign thread. */
  static final String FOREIGN_THREAD_WARNING = "audit/tenant-scope-foreign-thread";

  /** The innermost open scope of the thread, or {@code null}. */
  private static final ThreadLocal<Scope> CURRENT = new ThreadLocal<>();

  private AuditTenant() {
  }

  /**
   * The tenant of the innermost open scope of this thread.
   *
   * @return the tenant, or empty outside a scope and inside {@link #withoutTenant(Supplier)}
   */
  public static Optional<TenantId> current() {
    Scope scope = CURRENT.get();
    return scope == null ? Optional.empty() : Optional.ofNullable(scope.tenant);
  }

  /**
   * Opens a scope for {@code tenant} on the calling thread. It stays current until it is closed
   * or a nested scope is opened.
   *
   * @param tenant the tenant the records published in the scope belong to; non-null
   * @return the scope; close it on this thread
   * @throws NullPointerException when {@code tenant} is {@code null}
   */
  public static Scope open(TenantId tenant) {
    Objects.requireNonNull(tenant, "tenant");
    Scope scope = new Scope(tenant, CURRENT.get(), Thread.currentThread());
    CURRENT.set(scope);
    return scope;
  }

  /**
   * Runs {@code action} with {@code tenant} current on the calling thread and restores the scope
   * that was current before when it returns or throws. The form the producers use around their
   * {@code publish} call.
   *
   * @param tenant the tenant the records published by {@code action} belong to; non-null
   * @param action the work to run; non-null
   * @throws NullPointerException when an argument is {@code null}
   */
  public static void run(TenantId tenant, Runnable action) {
    Objects.requireNonNull(action, "action");
    try (Scope ignored = open(tenant)) {
      action.run();
    }
  }

  /**
   * Runs {@code action} with no tenant current on the calling thread, and restores the scope that
   * was current before when it returns or throws. For work a thread does on behalf of no single
   * tenant, so that its records do not inherit the tenant of the surrounding scope. Calling it
   * outside a scope is harmless.
   *
   * @param action the work to run; non-null
   * @param <T>    the result type of {@code action}
   * @return what {@code action} returns
   */
  public static <T> T withoutTenant(Supplier<T> action) {
    Objects.requireNonNull(action, "action");
    Scope detached = new Scope(null, CURRENT.get(), Thread.currentThread());
    CURRENT.set(detached);
    try {
      return action.get();
    } finally {
      detached.close();
    }
  }

  /**
   * Ends every scope of the calling thread and leaves it without a tenant. Called by
   * {@code JCustosServiceResolver.resetAll()}, so a scope a test left open does not lend its
   * tenant to whatever the thread does next. The scopes count as closed afterwards; closing one
   * of them again has no effect. Other threads are not touched.
   */
  public static void resetCurrentThread() {
    for (Scope scope = CURRENT.get(); scope != null; scope = scope.previous) {
      scope.closed = true;
    }
    CURRENT.remove();
  }

  /**
   * An open tenant scope. Closing it restores the tenant that was current when it was opened;
   * closing it twice has no effect. Closing an enclosing scope first also ends the scopes opened
   * inside it.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final class Scope implements AutoCloseable {

    /** {@code null} only for the scopes of {@link #withoutTenant(Supplier)}, never handed out. */
    private final TenantId tenant;
    private final Scope previous;
    private final Thread owner;
    private boolean closed;

    private Scope(TenantId tenant, Scope previous, Thread owner) {
      this.tenant = tenant;
      this.previous = previous;
      this.owner = owner;
    }

    /**
     * The tenant this scope makes current.
     *
     * @return the tenant
     */
    public TenantId tenant() {
      return tenant;
    }

    /**
     * Whether the scope is still open: neither closed itself, nor ended by closing an enclosing
     * scope, nor by {@link #resetCurrentThread()}. Meant for the thread that opened it.
     *
     * @return {@code true} while the scope is open
     */
    public boolean isOpen() {
      return !closed;
    }

    @Override
    public void close() {
      if (closed) {
        return;
      }
      Scope top = CURRENT.get();
      boolean onStack = false;
      for (Scope scope = top; scope != null; scope = scope.previous) {
        if (scope == this) {
          onStack = true;
          break;
        }
      }
      if (!onStack) {
        if (Thread.currentThread() != owner) {
          HasLogger.staticLogger().warn("{}: an audit tenant scope was closed on a thread that"
              + " did not open it; the opening thread keeps its tenant until it closes the scope"
              + " itself", FOREIGN_THREAD_WARNING);
          return;
        }
        // an enclosing scope was closed first and ended this one with it
        closed = true;
        return;
      }
      for (Scope scope = top; scope != this; scope = scope.previous) {
        scope.closed = true;
      }
      closed = true;
      if (previous == null) {
        CURRENT.remove();
      } else {
        CURRENT.set(previous);
      }
    }
  }
}
