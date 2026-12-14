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
package eu.jsentinel.jcustos.admin.emergency;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.util.Objects;
import java.util.Set;

/**
 * An account as the application's user store knows it, for the eligibility check of the
 * emergency access (Architecture-WebAuthn 8.2 of 00.86.00): only an account with the
 * administration permission and a role that carries a hardware requirement receives an
 * emergency link.
 *
 * @param subject     the account's subject; non-null
 * @param roles       its effective roles, the role hierarchy already applied; non-null
 * @param permissions its effective permissions; non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record EmergencyAccount(SubjectId subject, Set<RoleName> roles,
                               Set<PermissionName> permissions) {

  /** Validates and freezes the components. */
  public EmergencyAccount {
    Objects.requireNonNull(subject, "subject must not be null");
    roles = Set.copyOf(Objects.requireNonNull(roles, "roles must not be null"));
    permissions = Set.copyOf(Objects.requireNonNull(permissions, "permissions must not be null"));
  }
}
