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
package eu.jsentinel.jcustos.demo.skill.vaadin.security.roles;

import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStore;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.roles.HasRoles;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.roles.StaticRoleHierarchy;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.authorization.navigation.AccessDecision;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.User;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.MyLoginView;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.PublicHomeView;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.annotation.Annotation;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL084 (CWE-863): the skill's {@link RoleAccessEvaluator} authenticates first. An empty
 * {@code @VisibleFor({})} admits any signed-in subject and never an anonymous visitor, as the
 * library's {@code RoleBasedAccessEvaluator} does since JS-SEC-011. SL104: the roles are matched
 * through the configured {@code RoleHierarchy}, as the library matches them.
 */
@DisplayName("SL084, SL104 — RoleAccessEvaluator decision matrix")
class RoleAccessEvaluatorTest {

  private final RoleAccessEvaluator evaluator = new RoleAccessEvaluator();
  private final InMemorySubjectStore store = new InMemorySubjectStore();

  @BeforeEach
  void install() {
    SubjectStores.setSubjectStore(store);
    JCustosServiceResolver.setAuthorizationService(new RecordRolesAuthorizationService());
  }

  @AfterEach
  void reset() {
    store.clear();
    SubjectStores.reset();
    JCustosServiceResolver.setAuthorizationService(null);
    JCustosServiceResolver.setRoleHierarchy(null);
  }

  @Test
  @DisplayName("empty @VisibleFor for an anonymous visitor reroutes to the login view")
  void emptyAnnotationAnonymousReroutesToLogin() {
    AccessDecision decision = evaluator.evaluate(ctx(), new VisibleForLiteral());

    AccessDecision.Reroute reroute = assertInstanceOf(AccessDecision.Reroute.class, decision);
    assertEquals(MyLoginView.NAV, reroute.target(),
        "an empty role list means any signed-in subject, never anyone");
    assertFalse(reroute.asForward(), "anonymous reroute must not be a forward");
  }

  @Test
  @DisplayName("empty @VisibleFor grants any signed-in subject")
  void emptyAnnotationSignedInGrants() {
    store.setCurrentSubject(new User(1L, "plain", EnumSet.of(AuthorizationRole.USER)), User.class);

    assertInstanceOf(AccessDecision.Granted.class,
        evaluator.evaluate(ctx(), new VisibleForLiteral()));
  }

  @Test
  @DisplayName("a required role for an anonymous visitor reroutes to the login view")
  void requiredRoleAnonymousReroutesToLogin() {
    AccessDecision decision = evaluator.evaluate(ctx(), new VisibleForLiteral(AuthorizationRole.ADMIN));

    AccessDecision.Reroute reroute = assertInstanceOf(AccessDecision.Reroute.class, decision);
    assertEquals(MyLoginView.NAV, reroute.target());
  }

  @Test
  @DisplayName("a subject without the required role is forwarded to PublicHomeView")
  void wrongRoleForwardsHome() {
    store.setCurrentSubject(new User(2L, "plain", EnumSet.of(AuthorizationRole.USER)), User.class);

    AccessDecision decision = evaluator.evaluate(ctx(), new VisibleForLiteral(AuthorizationRole.ADMIN));

    AccessDecision.Reroute reroute = assertInstanceOf(AccessDecision.Reroute.class, decision);
    assertEquals(PublicHomeView.NAV, reroute.target());
    assertTrue(reroute.asForward());
  }

  @Test
  @DisplayName("a subject with the required role is granted")
  void matchingRoleGrants() {
    store.setCurrentSubject(new User(3L, "admin", EnumSet.of(AuthorizationRole.ADMIN)), User.class);

    assertInstanceOf(AccessDecision.Granted.class,
        evaluator.evaluate(ctx(), new VisibleForLiteral(AuthorizationRole.ADMIN)));
  }

  @Test
  @DisplayName("SL104: a role that implies the required role in the hierarchy is granted")
  void impliedRoleGrants() {
    // synthetic hierarchy: the enum knows ADMIN and USER only, so USER is made to imply ADMIN
    JCustosServiceResolver.setRoleHierarchy(StaticRoleHierarchy.builder()
        .role(new RoleName(AuthorizationRole.USER.name()))
        .inheritsFrom(new RoleName(AuthorizationRole.ADMIN.name()))
        .build());
    store.setCurrentSubject(new User(4L, "plain", EnumSet.of(AuthorizationRole.USER)), User.class);

    assertInstanceOf(AccessDecision.Granted.class,
        evaluator.evaluate(ctx(), new VisibleForLiteral(AuthorizationRole.ADMIN)),
        "the hierarchy must count, as in RoleBasedAccessEvaluator");
  }

  @Test
  @DisplayName("SL104: the hierarchy grants only what it implies")
  void hierarchyGrantsOnlyWhatItImplies() {
    JCustosServiceResolver.setRoleHierarchy(StaticRoleHierarchy.builder()
        .role(new RoleName(AuthorizationRole.ADMIN.name()))
        .inheritsFrom(new RoleName(AuthorizationRole.USER.name()))
        .build());
    store.setCurrentSubject(new User(5L, "plain", EnumSet.of(AuthorizationRole.USER)), User.class);

    AccessDecision decision = evaluator.evaluate(ctx(), new VisibleForLiteral(AuthorizationRole.ADMIN));

    AccessDecision.Reroute reroute = assertInstanceOf(AccessDecision.Reroute.class, decision,
        "ADMIN implies USER, never the other way round");
    assertEquals(PublicHomeView.NAV, reroute.target());
  }

  // ── Fixtures ──────────────────────────────────────────────────

  private static AccessContext ctx() {
    return new AccessContext("/test", RoleAccessEvaluatorTest.class, Map.of());
  }

  private record VisibleForLiteral(AuthorizationRole... roles) implements VisibleFor {
    @Override public AuthorizationRole[] value() { return roles; }
    @Override public Class<? extends Annotation> annotationType() { return VisibleFor.class; }
  }

  /** Answers the roles the subject record carries: no directory or backend needed. */
  private static final class RecordRolesAuthorizationService implements AuthorizationService<User> {
    @Override public HasRoles rolesFor(User subject) {
      List<RoleName> roles = subject.roles().stream().map(r -> new RoleName(r.name())).toList();
      return () -> roles;
    }
  }

  private static final class InMemorySubjectStore implements SubjectStore {
    private final Map<Class<?>, Object> subjects = new HashMap<>();

    @Override public <T> Optional<T> currentSubject(Class<T> subjectType) {
      return Optional.ofNullable(subjectType.cast(subjects.get(subjectType)));
    }

    @Override public <T> void setCurrentSubject(T subject, Class<T> subjectType) {
      subjects.put(subjectType, subject);
    }

    @Override public <T> void deleteCurrentSubject(Class<T> subjectType) {
      subjects.remove(subjectType);
    }

    void clear() {
      subjects.clear();
    }
  }
}
