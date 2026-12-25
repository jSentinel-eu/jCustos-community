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
package eu.jsentinel.jcustos.authorization.api.permissions;

import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.PermissionAuthorizationService;
import eu.jsentinel.jcustos.authorization.api.roles.HasRoles;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;

import java.lang.annotation.Annotation;
import java.util.Arrays;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Small concrete {@link PermissionBasedAccessEvaluator} for tests: the
 * active subject is fixed at construction, and the authorization service is
 * a real implementation that answers the subject's own roles and
 * permissions.
 */
final class SubjectPermissionEvaluator
    extends PermissionBasedAccessEvaluator<RequiresPermission, JCustosSubject> {

  static final String DENIED_ROUTE = "denied";

  private final JCustosSubject subject;
  private final AuthorizationService<JCustosSubject> service;

  SubjectPermissionEvaluator(JCustosSubject subject) {
    this(subject, new SubjectAuthorizationService());
  }

  SubjectPermissionEvaluator(JCustosSubject subject,
                             AuthorizationService<JCustosSubject> service) {
    this.subject = subject;
    this.service = service;
  }

  @Override
  public AuthorizationService<JCustosSubject> authorizationService() {
    return service;
  }

  @Override
  public JCustosSubject activeSubject() {
    return subject;
  }

  @Override
  public Set<PermissionName> requiredPermissions(RequiresPermission annotation) {
    return Arrays.stream(annotation.value())
        .map(PermissionName::new)
        .collect(Collectors.toUnmodifiableSet());
  }

  @Override
  public String alternativeNavigationTarget(AccessContext context, RequiresPermission annotation) {
    return DENIED_ROUTE;
  }

  static RequiresPermission requiresPermission(String... values) {
    return new RequiresPermission() {
      @Override
      public Class<? extends Annotation> annotationType() {
        return RequiresPermission.class;
      }

      @Override
      public String[] value() {
        return values;
      }
    };
  }

  /** Answers the roles and permissions carried by the subject itself. */
  static final class SubjectAuthorizationService
      implements PermissionAuthorizationService<JCustosSubject> {

    @Override
    public HasRoles rolesFor(JCustosSubject subject) {
      return subject::roleNames;
    }

    @Override
    public HasPermissions permissionsFor(JCustosSubject subject) {
      return subject::permissionNames;
    }
  }
}
