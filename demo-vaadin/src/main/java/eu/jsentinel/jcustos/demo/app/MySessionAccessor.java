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
package eu.jsentinel.jcustos.demo.app;

import eu.jsentinel.jcustos.demo.app.security.model.MyUser;
import eu.jsentinel.jcustos.demo.app.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;

import java.util.List;
import java.util.Optional;

import static java.util.Arrays.asList;

/**
 * Manual role checks of the demo's drawer and cards.
 * <p>
 * SL084 (CWE-863, CWE-636): the checks fail closed. Without a signed-in subject every check
 * answers {@code false}, and a {@code null} or empty role list is no longer read as
 * "no restriction" - it grants nothing, because a role list that arrives empty (a removed
 * constant, a configuration value that is blank in one environment) must not open an element
 * to every visitor. An element that every visitor may see is added without a check; one that
 * every signed-in subject may see asks {@link #isAuthenticated()}.
 */
public interface MySessionAccessor {

  /**
   * Whether a subject is signed in, without any role condition.
   *
   * @return {@code true} if the subject store holds a current {@link MyUser}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  static boolean isAuthenticated() {
    return SubjectStores.subjectStore().currentSubject(MyUser.class).isPresent();
  }

  /**
   * Whether the signed-in subject holds at least one of the given roles.
   *
   * @param authorizationRoles the roles of which the subject needs one; {@code null} or empty
   *                           grants nothing
   * @return {@code true} only for a signed-in subject holding one of the roles
   */
  static boolean isCurrentUserAuthorizedFor(AuthorizationRole... authorizationRoles) {
    final Optional<MyUser> currentSubject = SubjectStores.subjectStore().currentSubject(MyUser.class);
    if (currentSubject.isEmpty()) return false;
    if (authorizationRoles == null || authorizationRoles.length == 0) return false;
    final List<AuthorizationRole> roles = asList(authorizationRoles);
    final AuthorizationService<MyUser> authorizationService =
        JCustosServiceResolver.authorizationService();
    return authorizationService.rolesFor(currentSubject.get())
        .roleNames()
        .stream()
        .map(RoleName::roleName)
        .anyMatch(subjectRole -> roles.contains(AuthorizationRole.valueOf(subjectRole)));
  }
}
