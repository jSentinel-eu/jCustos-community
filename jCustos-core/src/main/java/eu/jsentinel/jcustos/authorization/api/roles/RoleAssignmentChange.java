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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.session.JCustosVersion;

import java.util.Objects;
import java.util.Set;

/**
 * One change of a subject's role assignments, as a {@link VersionBumpingRoleAssignmentStore}
 * reports it to its {@link RoleAssignmentChangeListener}s after the change was stored and the
 * subject's security version was raised (Architecture-WebAuthn 5.5 of 00.86.00).
 *
 * <p>{@code added} and {@code removed} are exact for {@link Operation#ASSIGN} and
 * {@link Operation#REVOKE}. For {@link Operation#SET} and {@link Operation#CLEAR} they are the
 * difference between the roles read just before and just after the change; a concurrent change
 * of the same subject can make that difference inexact. {@code rolesAfter} is the role set read
 * after the change. A listener that derives state from the change must therefore fail closed
 * when it misses one: the security-key requirement, for example, reads a missing enrolment
 * deadline as overdue.</p>
 *
 * @param key        the subject whose roles changed; non-null
 * @param operation  the store operation that made the change; non-null
 * @param added      the roles the subject gained; non-null
 * @param removed    the roles the subject lost; non-null
 * @param rolesAfter the subject's roles after the change; non-null
 * @param version    the subject's security version after the change; non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record RoleAssignmentChange(RoleAssignmentKey key,
                                   Operation operation,
                                   Set<RoleName> added,
                                   Set<RoleName> removed,
                                   Set<RoleName> rolesAfter,
                                   JCustosVersion version) {

  /**
   * The {@link RoleAssignmentStore} operation behind a change.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public enum Operation {
    /** {@link RoleAssignmentStore#assignRole}. */
    ASSIGN,
    /** {@link RoleAssignmentStore#revokeRole}. */
    REVOKE,
    /** {@link RoleAssignmentStore#setRoles}. */
    SET,
    /** {@link RoleAssignmentStore#clearRoles}. */
    CLEAR
  }

  /** Validates the components and copies the sets. */
  public RoleAssignmentChange {
    Objects.requireNonNull(key, "key must not be null");
    Objects.requireNonNull(operation, "operation must not be null");
    added = Set.copyOf(Objects.requireNonNull(added, "added must not be null"));
    removed = Set.copyOf(Objects.requireNonNull(removed, "removed must not be null"));
    rolesAfter = Set.copyOf(Objects.requireNonNull(rolesAfter, "rolesAfter must not be null"));
    Objects.requireNonNull(version, "version must not be null");
  }
}
