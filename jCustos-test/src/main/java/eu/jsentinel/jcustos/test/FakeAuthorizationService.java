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
package eu.jsentinel.jcustos.test;

import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.permissions.HasPermissions;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.HasRoles;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import static java.util.Objects.requireNonNull;

/**
 * Programmable in-memory {@link AuthorizationService} for tests.
 * <p>
 * Roles and permissions per subject are configured via
 * {@link #put(Object, Set, Set)} / {@link #putRoles(Object, Set)} /
 * {@link #putPermissions(Object, Set)}. Unknown subjects yield empty
 * roles and permissions — never throws, so policies see a graceful
 * deny instead of an exception.
 * <p>
 * Thread-safe (ER49): the grants of all subjects live in one
 * {@link ConcurrentHashMap}, one immutable entry per subject holding its
 * roles and permissions together. {@link #put(Object, Set, Set)} replaces
 * both in a single atomic step, and {@link #putRoles(Object, Set)} /
 * {@link #putPermissions(Object, Set)} update their half atomically
 * without losing a concurrent update of the other half. Consumers may
 * therefore configure and query the fake from parallel tests.
 * {@link #clear()} is not atomic with respect to concurrent writers: an
 * entry written while it runs may survive.
 *
 * @param <U> subject type
 */
public final class FakeAuthorizationService<U> implements AuthorizationService<U> {

  // ER49: one entry per subject so put() replaces roles and permissions in a
  // single map operation. Nulls are rejected by requireNonNull before they
  // reach the map, so ConcurrentHashMap's null rule is never hit.
  private final Map<U, Grants> grants = new ConcurrentHashMap<>();

  /** Immutable roles and permissions of one subject. */
  private record Grants(Set<RoleName> roles, Set<PermissionName> permissions) {

    private static final Grants NONE = new Grants(Set.of(), Set.of());

    private Grants withRoles(Set<RoleName> newRoles) {
      return new Grants(newRoles, permissions);
    }

    private Grants withPermissions(Set<PermissionName> newPermissions) {
      return new Grants(roles, newPermissions);
    }
  }

  /**
   * Replaces any existing roles and permissions for {@code subject}.
   *
   * @param subject       non-{@code null} subject
   * @param subjectRoles  read-only set of roles; must not be {@code null}
   * @param subjectPerms  read-only set of permissions; must not be {@code null}
   * @return this fake
   */
  public FakeAuthorizationService<U> put(
      U subject, Set<RoleName> subjectRoles, Set<PermissionName> subjectPerms) {
    requireNonNull(subject, "subject must not be null");
    grants.put(subject, new Grants(
        Set.copyOf(requireNonNull(subjectRoles, "subjectRoles must not be null")),
        Set.copyOf(requireNonNull(subjectPerms, "subjectPerms must not be null"))));
    return this;
  }

  /**
   * Replaces only the roles for {@code subject}; existing permissions
   * stay in place.
   *
   * @param subject      non-{@code null} subject
   * @param subjectRoles new role set
   * @return this fake
   */
  public FakeAuthorizationService<U> putRoles(U subject, Set<RoleName> subjectRoles) {
    requireNonNull(subject, "subject must not be null");
    Set<RoleName> copy = Set.copyOf(requireNonNull(subjectRoles, "subjectRoles must not be null"));
    grants.merge(subject, Grants.NONE.withRoles(copy), (current, ignored) -> current.withRoles(copy));
    return this;
  }

  /**
   * Replaces only the permissions for {@code subject}; existing roles
   * stay in place.
   *
   * @param subject      non-{@code null} subject
   * @param subjectPerms new permission set
   * @return this fake
   */
  public FakeAuthorizationService<U> putPermissions(U subject, Set<PermissionName> subjectPerms) {
    requireNonNull(subject, "subject must not be null");
    Set<PermissionName> copy =
        Set.copyOf(requireNonNull(subjectPerms, "subjectPerms must not be null"));
    grants.merge(subject, Grants.NONE.withPermissions(copy),
        (current, ignored) -> current.withPermissions(copy));
    return this;
  }

  /** Clears all role and permission entries. */
  public void clear() {
    grants.clear();
  }

  @Override
  public HasRoles rolesFor(U subject) {
    Set<RoleName> assigned = lookup(subject).roles();
    return () -> List.copyOf(assigned);
  }

  @Override
  public HasPermissions permissionsFor(U subject) {
    Set<PermissionName> assigned = lookup(subject).permissions();
    return () -> List.copyOf(assigned);
  }

  // ConcurrentHashMap.get(null) throws; an unknown or null subject is a
  // graceful deny, exactly as with the former HashMap.
  private Grants lookup(U subject) {
    return subject == null ? Grants.NONE : grants.getOrDefault(subject, Grants.NONE);
  }
}
