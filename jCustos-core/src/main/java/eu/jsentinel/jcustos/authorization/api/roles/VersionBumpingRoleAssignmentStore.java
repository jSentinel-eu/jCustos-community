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
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.JCustosVersionStore;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

import static java.util.Objects.requireNonNull;

/**
 * A {@link RoleAssignmentStore} decorator that raises the subject's security version with every
 * role change (Architecture-WebAuthn 2.2, 5.5 of 00.86.00, work package S5c).
 *
 * <p>Roles are looked up live ({@link StoreBackedRoleAuthorizationService}), so without a version
 * change a role granted to a subject would be active at once in every session the subject has
 * open - also in a session that signed in with the password only, before the role demanded a
 * security key. The decorator closes that gap through the existing version mechanism: every
 * change ends the subject's sessions, at once through {@code VaadinJCustosVersionChangeBridge}
 * when the version store is an {@code ObservableJCustosVersionStore}, otherwise on the next
 * request through {@code JCustosVersionEnforcer} ({@code SessionStale}). The new sign-in then
 * meets the requirement of the new role, or the role is withheld.</p>
 *
 * <ul>
 *   <li>{@link #assignRole} and {@link #revokeRole} raise the version when the wrapped store
 *       reports a change ({@code true}); an assignment that was already there and a revocation of
 *       a role that was not there change nothing and raise nothing.</li>
 *   <li>{@link #setRoles} and {@link #clearRoles} raise the version <em>every time</em>, also when
 *       the role set stays the same. A comparison of the sets before and after cannot be made
 *       atomic over the {@link RoleAssignmentStore} interface; an unconditional raise never
 *       leaves a changed role set without one.</li>
 *   <li>The version is raised <em>after</em> the change was stored. A session that signs in
 *       between the change and the raise sees the new roles and is ended once more - never the
 *       reverse, a session that keeps a version newer than its roles.</li>
 *   <li>When the raise fails, a change that <em>added</em> roles is undone before the failure
 *       is rethrown: the roles the operation added are revoked again, so no session holds a role
 *       that the version mechanism did not announce (fail closed). A change that only removed
 *       roles is kept, because keeping a revocation never widens access; the failure is
 *       rethrown all the same.</li>
 *   <li>After the raise the {@link RoleAssignmentChangeListener}s hear of the change. A listener
 *       that throws is logged with its class and the class of the exception and skipped; the
 *       change stands and the remaining listeners still run.</li>
 *   <li>{@link #findRoles} reads through.</li>
 * </ul>
 *
 * <p>The decorator wraps any {@link RoleAssignmentStore}: {@link InMemoryRoleAssignmentStore},
 * {@code EclipseStoreRoleAssignmentStore} or an application's own. Every code path that changes
 * roles must use the decorator; a change made directly on the wrapped store raises nothing. The
 * version store should be the registered one, so that an {@code ObservableJCustosVersionStore}
 * reports the raise.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class VersionBumpingRoleAssignmentStore implements RoleAssignmentStore, HasLogger {

  private final RoleAssignmentStore delegate;
  private final JCustosVersionStore versionStore;
  private final List<RoleAssignmentChangeListener> listeners = new CopyOnWriteArrayList<>();

  /**
   * @param delegate     the store that keeps the role assignments; non-null
   * @param versionStore the store of the security versions, typically the registered one;
   *                     non-null
   */
  public VersionBumpingRoleAssignmentStore(RoleAssignmentStore delegate,
                                           JCustosVersionStore versionStore) {
    this.delegate = requireNonNull(delegate, "delegate must not be null");
    this.versionStore = requireNonNull(versionStore, "versionStore must not be null");
  }

  /** @return the store this decorator writes through */
  public RoleAssignmentStore delegate() {
    return delegate;
  }

  /** @return the store whose versions this decorator raises */
  public JCustosVersionStore versionStore() {
    return versionStore;
  }

  /**
   * Registers a listener. Registering the same instance twice keeps one registration.
   *
   * @param listener the listener; non-null
   * @return this store, for chaining
   */
  public VersionBumpingRoleAssignmentStore addListener(RoleAssignmentChangeListener listener) {
    requireNonNull(listener, "listener must not be null");
    if (!listeners.contains(listener)) {
      listeners.add(listener);
    }
    return this;
  }

  /**
   * Removes a listener; unknown or {@code null} listeners are ignored.
   *
   * @param listener the listener to remove
   */
  public void removeListener(RoleAssignmentChangeListener listener) {
    listeners.remove(listener);
  }

  @Override
  public Set<RoleName> findRoles(RoleAssignmentKey key) {
    return delegate.findRoles(key);
  }

  @Override
  public void setRoles(RoleAssignmentKey key, Set<RoleName> roles) {
    requireNonNull(key, "key must not be null");
    Set<RoleName> requested = roles == null ? Set.of() : Set.copyOf(roles);
    Set<RoleName> before = delegate.findRoles(key);
    delegate.setRoles(key, requested);
    Set<RoleName> added = difference(requested, before);
    JCustosVersion version = raise(key, added);
    notifyListeners(new RoleAssignmentChange(key, RoleAssignmentChange.Operation.SET, added,
        difference(before, requested), delegate.findRoles(key), version));
  }

  @Override
  public boolean assignRole(RoleAssignmentKey key, RoleName role) {
    requireNonNull(key, "key must not be null");
    requireNonNull(role, "role must not be null");
    if (!delegate.assignRole(key, role)) {
      return false;
    }
    JCustosVersion version = raise(key, Set.of(role));
    notifyListeners(new RoleAssignmentChange(key, RoleAssignmentChange.Operation.ASSIGN,
        Set.of(role), Set.of(), delegate.findRoles(key), version));
    return true;
  }

  @Override
  public boolean revokeRole(RoleAssignmentKey key, RoleName role) {
    requireNonNull(key, "key must not be null");
    requireNonNull(role, "role must not be null");
    if (!delegate.revokeRole(key, role)) {
      return false;
    }
    JCustosVersion version = raise(key, Set.of());
    notifyListeners(new RoleAssignmentChange(key, RoleAssignmentChange.Operation.REVOKE,
        Set.of(), Set.of(role), delegate.findRoles(key), version));
    return true;
  }

  @Override
  public void clearRoles(RoleAssignmentKey key) {
    requireNonNull(key, "key must not be null");
    Set<RoleName> before = delegate.findRoles(key);
    delegate.clearRoles(key);
    JCustosVersion version = raise(key, Set.of());
    notifyListeners(new RoleAssignmentChange(key, RoleAssignmentChange.Operation.CLEAR,
        Set.of(), before, Set.of(), version));
  }

  /**
   * Raises the subject's version; on failure revokes {@code added} again and rethrows.
   */
  private JCustosVersion raise(RoleAssignmentKey key, Set<RoleName> added) {
    try {
      return versionStore.increment(new JCustosVersionKey(key.tenant(), key.subjectId()));
    } catch (RuntimeException raiseFailure) {
      // fail closed: no role stays granted that the version mechanism did not announce
      for (RoleName role : added) {
        try {
          delegate.revokeRole(key, role);
        } catch (RuntimeException undoFailure) {
          raiseFailure.addSuppressed(undoFailure);
        }
      }
      logger().warn("roles/version-raise-failed: the security version could not be raised ({}); "
              + "{} added role(s) were revoked again", raiseFailure.getClass().getName(),
          added.size());
      throw raiseFailure;
    }
  }

  private void notifyListeners(RoleAssignmentChange change) {
    for (RoleAssignmentChangeListener listener : listeners) {
      try {
        listener.onRoleAssignmentChanged(change);
      } catch (RuntimeException listenerFailure) {
        // the class names only; a message may carry a subject id (CWE-532)
        logger().warn("A role assignment change listener ({}) failed ({}); the change stands",
            listener.getClass().getName(), listenerFailure.getClass().getName());
      }
    }
  }

  private static Set<RoleName> difference(Set<RoleName> minuend, Set<RoleName> subtrahend) {
    Set<RoleName> result = new HashSet<>(minuend);
    result.removeAll(subtrahend);
    return Set.copyOf(result);
  }
}
