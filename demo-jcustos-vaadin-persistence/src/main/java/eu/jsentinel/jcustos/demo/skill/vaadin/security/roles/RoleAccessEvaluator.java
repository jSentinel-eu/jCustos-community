package eu.jsentinel.jcustos.demo.skill.vaadin.security.roles;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.AccessEvaluator;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.roles.RoleMatcher;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.authorization.navigation.AccessDecision;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.User;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.PublicHomeView;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.MyLoginView;

import java.util.Set;
import java.util.stream.Collectors;

import static java.util.Arrays.stream;

/**
 * Evaluates {@link VisibleFor @VisibleFor} restrictions on route views.
 *
 * <ul>
 *   <li>No subject in the SubjectStore → reroute to login. This check runs
 *       first, whatever the annotation requires (SL084).</li>
 *   <li>Empty role list ({@code @VisibleFor({})}) → any signed-in subject is
 *       granted, never an anonymous visitor - the semantics of the library's
 *       {@code RoleBasedAccessEvaluator} (JS-SEC-011).</li>
 *   <li>Subject lacks every required role → forward to PublicHomeView,
 *       the landing page every visitor may see. Never to DashboardView:
 *       it carries {@code @VisibleFor} itself, and a denial that points to
 *       the denied view ends in the error view (JS-SEC-158).</li>
 *   <li>Subject holds at least one required role, directly or through the
 *       configured {@code RoleHierarchy} → granted. The roles are matched with
 *       {@link RoleMatcher#containsAnyImplied}, as the library's
 *       {@code RoleBasedAccessEvaluator} matches them (SL104): a role that
 *       implies {@code ADMIN} in the hierarchy satisfies {@code @VisibleFor(ADMIN)}.
 *       Without a registered hierarchy the noop hierarchy applies, and only the
 *       role itself matches.</li>
 * </ul>
 */
public class RoleAccessEvaluator
    implements AccessEvaluator<VisibleFor>, HasLogger {

  @Override
  public AccessDecision evaluate(AccessContext context, VisibleFor annotation) {
    // SL084 (CWE-863): authenticate first, as RoleBasedAccessEvaluator does since JS-SEC-011.
    // An empty role list means "any signed-in subject", never "anyone", so the subject check
    // runs before the empty-roles short-circuit.
    var currentSubject = SubjectStores.subjectStore().currentSubject(User.class);
    if (currentSubject.isEmpty()) {
      return AccessDecision.denied(MyLoginView.NAV, false);
    }

    Set<RoleName> requiredRoles = stream(annotation.value())
        .map(Enum::name)
        .map(RoleName::new)
        .collect(Collectors.toSet());

    if (requiredRoles.isEmpty()) {
      return AccessDecision.granted();
    }

    AuthorizationService<User> authorizationService =
        JCustosServiceResolver.authorizationService();
    // SL104 (JS-SEC-011): the role hierarchy counts, as in RoleBasedAccessEvaluator
    if (RoleMatcher.containsAnyImplied(
        authorizationService.rolesFor(currentSubject.get()).roleNames(),
        requiredRoles,
        JCustosServiceResolver.roleHierarchy())) {
      return AccessDecision.granted();
    }
    return AccessDecision.denied(PublicHomeView.NAV, true);
  }
}
