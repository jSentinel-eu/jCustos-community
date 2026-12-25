package eu.jsentinel.jcustos.demo.skill.rest.security;

import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.rest.BearerTokenExtractor;
import eu.jsentinel.jcustos.rest.RestJCustosVersionContext;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionMetadata;
import eu.jsentinel.jcustos.session.SessionPolicy;
import eu.jsentinel.jcustos.session.SessionPolicyDecision;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.User;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectoryProvider;

import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Resolves the current {@link JCustosSubject} from a Bearer token.
 *
 * <p>Used by {@code RestAuthorizationFilter} (via the {@code Router})
 * to know <em>who</em> is making the request. The user is loaded from
 * the {@code UserDirectory} on every request — a token names a user id,
 * not a frozen copy of the user — and roles + permissions come from the
 * {@link AuthorizationService}. A deleted user resolves to nothing.
 *
 * <p>The other three methods feed the library's per-request checks:
 * session lifetime ({@link #resolveSessionMetadata}), security-version
 * drift ({@link #resolveJCustosVersionContext}) and revocation through
 * the {@code SessionStore} ({@link #resolveSessionId}). All of them name
 * the session by its {@code SessionRef}, never by the token. Do not
 * drop them: {@code RestSecurity.bootstrap()} reports a resolver without
 * them as {@code rest/session-lifetime-inert},
 * {@code rest/security-version-inert} or
 * {@code rest/session-revocation-inert} (SB60, since 00.84.30).
 */
public final class MyRestSubjectResolver implements RestSubjectResolver {

  private static final BearerTokenExtractor BEARER = new BearerTokenExtractor();

  @Override
  public Optional<JCustosSubject> resolveSubject(RestRequest request) {
    return BEARER.extract(request)
        .flatMap(TokenStore.INSTANCE::resolve)
        .flatMap(session -> UserDirectoryProvider.directory().findById(session.userId()))
        .map(this::toSubject);
  }

  /**
   * The session view the library's lifetime check evaluates, with
   * {@code lastActivityAt} as it stood <em>before</em> this request.
   *
   * <p>The method only reads; it never records activity (SB39, CWE-613).
   * The {@code Router} records it after the authorisation filter has
   * accepted the request, so neither a request refused for an expired
   * session ({@code 401}) nor one refused for a missing permission
   * ({@code 403}) extends the session.
   *
   * <p>SB33 (CWE-613): a session the registered {@code SessionPolicy} no
   * longer rates {@code Active} is revoked here - token and session
   * record - and the view is returned all the same, so the filter refuses
   * this request and audits {@code SessionExpired} once. The retry with
   * the same token finds no session and is refused as well.
   */
  @Override
  public Optional<SessionMetadata> resolveSessionMetadata(RestRequest request) {
    Optional<String> token = BEARER.extract(request);
    Optional<TokenStore.Session> session = token.flatMap(TokenStore.INSTANCE::resolve);
    if (session.isEmpty()) {
      return Optional.empty();
    }
    TokenStore.Session s = session.get();
    SessionMetadata view = new SessionMetadata(
        String.valueOf(s.userId()), s.createdAt(), s.lastActivityAt());
    SessionPolicy<Object> policy = JCustosServiceResolver.sessionPolicy();
    if (!(policy.evaluate(view) instanceof SessionPolicyDecision.Active)) {
      TokenStore.INSTANCE.revoke(token.get());
      SessionStoreProvider.sessionStore().delete(SessionId.of(s.reference()));
    }
    return Optional.of(view);
  }

  @Override
  public Optional<RestJCustosVersionContext> resolveJCustosVersionContext(RestRequest request) {
    return BEARER.extract(request)
        .flatMap(TokenStore.INSTANCE::resolve)
        .filter(session -> session.snapshot() != null)
        .map(session -> new RestJCustosVersionContext(
            SubjectId.of(String.valueOf(session.userId())),
            TenantId.DEFAULT,
            session.snapshot(),
            session.reference()));
  }

  @Override
  public Optional<SessionId> resolveSessionId(RestRequest request) {
    return BEARER.extract(request)
        .flatMap(TokenStore.INSTANCE::resolve)
        .map(session -> SessionId.of(session.reference()));
  }

  private JCustosSubject toSubject(User user) {
    // Roles through the registered service: with .securityKeys(...) that is the role
    // withholding, and RestAuthorizationFilter restricts the subject once more before it
    // decides (SC014) - a key-requiring role needs the key proof of the session either way.
    AuthorizationService<User> authz =
        JCustosServiceResolver.authorizationService();
    Set<RoleName> roles = authz.rolesFor(user).roleNames().stream()
        .collect(Collectors.toUnmodifiableSet());
    Set<PermissionName> perms = authz.permissionsFor(user).permissionNames().stream()
        .collect(Collectors.toUnmodifiableSet());
    return new JCustosSubject(
        String.valueOf(user.id()),
        user.name(),
        roles,
        perms);
  }
}
