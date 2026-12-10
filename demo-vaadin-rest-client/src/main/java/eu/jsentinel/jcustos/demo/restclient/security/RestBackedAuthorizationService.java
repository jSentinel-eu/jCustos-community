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
package eu.jsentinel.jcustos.demo.restclient.security;

import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.autoservice.api.JCustosAutoService;
import eu.jsentinel.jcustos.authorization.api.permissions.HasPermissions;
import eu.jsentinel.jcustos.authorization.api.roles.HasRoles;
import eu.jsentinel.jcustos.demo.restclient.backend.RemoteUser;

import java.util.Objects;

/**
 * Authorization data is delivered by the backend and cached on the
 * {@link RemoteUser} snapshot. This service returns the snapshot, so a UI
 * decision itself costs no round-trip.
 * <p>
 * SB76 (CWE-613): the snapshot is a cache of bounded freshness, not a grant
 * of its own. {@link BackendSnapshotRevalidator} confirms it with the backend
 * before a navigation, and before an in-view action the UI decides itself
 * ({@link BackendSnapshotRevalidator#confirmCurrent()}), once it is older than
 * its interval (30 seconds by default) and replaces it when the roles or permissions changed; any
 * {@code 401} of the backend - at a revalidation or from an action - ends the
 * session through {@link BackendSessionGuard} and discards the snapshot.
 */
@JCustosAutoService(AuthorizationService.class)
public class RestBackedAuthorizationService implements AuthorizationService<RemoteUser> {

  @Override
  public HasRoles rolesFor(RemoteUser subject) {
    Objects.requireNonNull(subject, "subject");
    return subject;
  }

  @Override
  public HasPermissions permissionsFor(RemoteUser subject) {
    Objects.requireNonNull(subject, "subject");
    return subject;
  }
}
