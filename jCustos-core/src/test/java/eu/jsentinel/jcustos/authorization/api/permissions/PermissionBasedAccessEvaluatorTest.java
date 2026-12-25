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

import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.roles.HasRoles;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.authorization.navigation.AccessDecision;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;

import static eu.jsentinel.jcustos.authorization.api.permissions.SubjectPermissionEvaluator.requiresPermission;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/**
 * ER35: {@link PermissionBasedAccessEvaluator} matches with
 * {@link PermissionMatcher} (ANY semantics, terminal wildcard) and fails
 * closed.
 */
@DisplayName("PermissionBasedAccessEvaluator (ER35)")
class PermissionBasedAccessEvaluatorTest {

  private static final AccessContext CONTEXT =
      new AccessContext("/docs", Object.class, Map.of());

  private static JCustosSubject subjectWith(String... permissions) {
    Set<PermissionName> granted = Arrays.stream(permissions)
        .map(PermissionName::new)
        .collect(Collectors.toUnmodifiableSet());
    return new JCustosSubject("u-1", "User", Set.of(), granted);
  }

  @Test
  @DisplayName("a granted wildcard covers a required permission of the same resource")
  void wildcardGrants() {
    AccessDecision decision = new SubjectPermissionEvaluator(subjectWith("doc:*"))
        .evaluate(CONTEXT, requiresPermission("doc:read"));
    assertInstanceOf(AccessDecision.Granted.class, decision);
  }

  @Test
  @DisplayName("a wildcard does not cover a resource that merely shares the prefix")
  void wildcardDoesNotCoverSiblingResource() {
    AccessDecision decision = new SubjectPermissionEvaluator(subjectWith("doc:*"))
        .evaluate(CONTEXT, requiresPermission("docs:read"));
    assertEquals(new AccessDecision.Reroute(SubjectPermissionEvaluator.DENIED_ROUTE, true),
        decision);
  }

  @Test
  @DisplayName("ANY semantics: one matching required permission is enough")
  void anySemantics() {
    AccessDecision decision = new SubjectPermissionEvaluator(subjectWith("doc:read"))
        .evaluate(CONTEXT, requiresPermission("doc:read", "doc:delete"));
    assertInstanceOf(AccessDecision.Granted.class, decision);
  }

  @Test
  @DisplayName("an exact match still grants, a missing permission is denied")
  void exactMatchAndMissing() {
    assertInstanceOf(AccessDecision.Granted.class,
        new SubjectPermissionEvaluator(subjectWith("doc:read"))
            .evaluate(CONTEXT, requiresPermission("doc:read")));
    assertInstanceOf(AccessDecision.Reroute.class,
        new SubjectPermissionEvaluator(subjectWith("doc:read"))
            .evaluate(CONTEXT, requiresPermission("doc:delete")));
  }

  @Test
  @DisplayName("an empty requirement is denied, even for a wildcard holder")
  void emptyRequirementDenied() {
    AccessDecision decision = new SubjectPermissionEvaluator(subjectWith("doc:*"))
        .evaluate(CONTEXT, requiresPermission());
    assertInstanceOf(AccessDecision.Reroute.class, decision);
  }

  @Test
  @DisplayName("without an active subject access is denied and the service is not consulted")
  void noSubjectDenied() {
    AtomicInteger calls = new AtomicInteger();
    AuthorizationService<JCustosSubject> counting =
        new PermissionAuthorizationServiceCounting(calls);
    AccessDecision decision = new SubjectPermissionEvaluator(null, counting)
        .evaluate(CONTEXT, requiresPermission("doc:read"));
    assertEquals(new AccessDecision.Reroute(SubjectPermissionEvaluator.DENIED_ROUTE, false),
        decision);
    assertEquals(0, calls.get());
  }

  @Test
  @DisplayName("a subject without permissions is denied")
  void subjectWithoutPermissionsDenied() {
    AccessDecision decision = new SubjectPermissionEvaluator(subjectWith())
        .evaluate(CONTEXT, requiresPermission("doc:read"));
    assertFalse(decision instanceof AccessDecision.Granted);
  }

  @Test
  @DisplayName("a service answering no permission collection is denied")
  void nullPermissionCollectionDenied() {
    AuthorizationService<JCustosSubject> blank = new AuthorizationService<>() {
      @Override
      public HasRoles rolesFor(JCustosSubject subject) {
        return Set::of;
      }

      @Override
      public HasPermissions permissionsFor(JCustosSubject subject) {
        return () -> null;
      }
    };
    AccessDecision decision = new SubjectPermissionEvaluator(subjectWith("doc:*"), blank)
        .evaluate(CONTEXT, requiresPermission("doc:read"));
    assertInstanceOf(AccessDecision.Reroute.class, decision);
  }

  /** Real service that counts its calls and answers the subject's permissions. */
  private static final class PermissionAuthorizationServiceCounting
      implements AuthorizationService<JCustosSubject> {

    private final AtomicInteger calls;

    PermissionAuthorizationServiceCounting(AtomicInteger calls) {
      this.calls = calls;
    }

    @Override
    public HasRoles rolesFor(JCustosSubject subject) {
      calls.incrementAndGet();
      return subject::roleNames;
    }

    @Override
    public HasPermissions permissionsFor(JCustosSubject subject) {
      calls.incrementAndGet();
      return subject::permissionNames;
    }
  }
}
