package eu.jsentinel.jcustos.demo.skill.rest.handlers;

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.bootstrap.PasswordPolicy;
import com.sun.net.httpserver.HttpExchange;
import eu.jsentinel.jcustos.demo.skill.rest.Json;
import eu.jsentinel.jcustos.demo.skill.rest.Router;
import eu.jsentinel.jcustos.demo.skill.rest.security.TokenStore;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.BootstrapBuilder;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.User;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectory;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectoryError;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.skill.rest.security.services.VersionBumper;

import java.io.IOException;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * {@code GET /api/users}                      — list users
 * {@code POST /api/users}                     — create
 *     body {@code {"username":"...","password":"...","name":"...","role":"USER"}}
 * {@code DELETE /api/users/{id}}              — delete
 * {@code PUT /api/users/{id}/password}        — replace the password
 *     body {@code {"password":"..."}}
 * {@code POST /api/users/{id}/roles/{role}}   — assign role
 * {@code DELETE /api/users/{id}/roles/{role}} — revoke role
 *
 * <p>Hardening-skill replacement for the users endpoint. Requires
 * permission {@code admin:roles}. Each route has its own path pattern,
 * so a role revocation can never reach {@code delete} (JS-SEC-132). The
 * last administrator can neither be deleted nor lose the {@code ADMIN}
 * role.
 *
 * <p>Every mutation of an existing account — {@code delete},
 * {@code changePassword}, {@code assignRole}, {@code revokeRole} — calls
 * {@link VersionBumper#bump(User)}, so the affected user's open Bearer
 * token is refused with {@code 401 + WWW-Authenticate: SessionStale} on
 * the next request by the drift filter the {@code Router} runs.
 * {@code create} bumps nothing: the new account has a fresh id and no
 * session yet.
 *
 * <p>The password of a new account and of a password change has to pass
 * {@link BootstrapBuilder#accountPasswordPolicy()} (SL091, CWE-521, since
 * 00.87.00): at least {@link BootstrapBuilder#MIN_PASSWORD_LENGTH} code
 * points - the rule the first administrator is held to - and, in this layer,
 * the {@code PasswordPreflight}. A refused password answers {@code 422} with
 * the reason, and nothing is changed. Until 00.87.00 only the preflight ran,
 * and an empty or short password was accepted.
 *
 * <p>Creating a user never replaces an account (SB38): a user name in
 * use answers {@code 409 {"error":"user already exists"}}, and the
 * directory assigns the id. A compromised account is reset with
 * {@code PUT /api/users/{id}/password}, which keeps the id and ends the
 * account's open sessions, or by deleting it — not by creating it again.
 * The directory enforces both rules and the last-administrator rule
 * itself; the checks here only answer early.
 *
 * <p>A change the directory cannot store is not applied and answers
 * {@code 500}; a retry runs it again (SB77). A deletion that fails that
 * way still ends the account's open tokens: the administrator meant to
 * remove the account, so it does not keep its access until the retry.
 *
 * <p>Every change names the acting administrator in the audit trail (SL113,
 * CWE-778): the handler passes the {@code subjectId()} of the
 * {@link JCustosSubject} it was called with - the subject the authorisation
 * filter checked - on to the directory, which audits it as {@code createdBy},
 * {@code deletedBy}, {@code assignedBy} and {@code revokedBy}.
 *
 * <p>{@code create} answers {@code 400} for a user name or a name longer
 * than {@link Json#MAX_FIELD_LENGTH} characters and for a user name with a
 * control character (NB05, since 00.85.00).
 */
public final class UsersHandler {

  /** The 409 message for a refusal that names no operation of its own. */
  private static final String KEEP_AN_ADMINISTRATOR = "the last administrator must keep the ADMIN role";

  private UsersHandler() {
  }

  @RequiresPermission("admin:roles")
  public static void list(HttpExchange exchange, JCustosSubject subject) throws IOException {
    UserDirectory dir = UserDirectoryProvider.directory();
    List<Map<String, Object>> body = dir.all()
        .map(UsersHandler::project)
        .toList();
    Router.respondJson(exchange, HttpStatus.OK.code(), Json.encode(body));
  }

  @RequiresPermission("admin:roles")
  public static void create(HttpExchange exchange, JCustosSubject subject) throws IOException {
    Map<String, String> body = Json.parseFlat(Router.readBody(exchange));
    String username = body.get("username");
    String password = body.get("password");
    String name = body.getOrDefault("name", username);
    String roleName = body.getOrDefault("role", "USER");
    if (username == null || password == null) {
      Router.respondJson(exchange, HttpStatus.BAD_REQUEST.code(),
          Json.encode(Map.of("error", "username and password required")));
      return;
    }
    // NB05 (CWE-770, CWE-117): bounded user and display names
    if (!Json.boundedName(username) || !Json.boundedField(name)) {
      Router.respondJson(exchange, HttpStatus.BAD_REQUEST.code(),
          Json.encode(Map.of("error", "invalid username or name")));
      return;
    }
    if (refusedPassword(exchange, password)) {
      return;
    }
    AuthorizationRole role;
    try {
      role = AuthorizationRole.valueOf(roleName);
    } catch (IllegalArgumentException e) {
      Router.respondJson(exchange, HttpStatus.BAD_REQUEST.code(),
          Json.encode(Map.of("error", "unknown role")));
      return;
    }
    Result<User, UserDirectoryError> created = UserDirectoryProvider.directory()
        .createUser(username, password, name, EnumSet.of(AuthorizationRole.USER, role),
            subject.subjectId());
    if (refused(exchange, created, KEEP_AN_ADMINISTRATOR)) {
      return;
    }
    Router.respondJson(exchange, HttpStatus.CREATED.code(), Json.encode(project(created.getOrThrow())));
  }

  @RequiresPermission("admin:roles")
  public static void changePassword(HttpExchange exchange, JCustosSubject subject) throws IOException {
    Optional<User> existing = userFromPath(exchange);
    if (existing.isEmpty()) {
      Router.respond(exchange, HttpStatus.NOT_FOUND.code(), HttpStatus.NOT_FOUND.reason());
      return;
    }
    String password = Json.parseFlat(Router.readBody(exchange)).get("password");
    if (password == null) {
      Router.respondJson(exchange, HttpStatus.BAD_REQUEST.code(),
          Json.encode(Map.of("error", "password required")));
      return;
    }
    if (refusedPassword(exchange, password)) {
      return;
    }
    Result<User, UserDirectoryError> changed = UserDirectoryProvider.directory()
        .changePassword(existing.get().id(), password);
    if (refused(exchange, changed, KEEP_AN_ADMINISTRATOR)) {
      return;
    }
    VersionBumper.bump(existing.get());
    TokenStore.INSTANCE.revokeAllOf(existing.get().id());
    Router.respondJson(exchange, HttpStatus.OK.code(), "{\"ok\":true}");
  }

  @RequiresPermission("admin:roles")
  public static void delete(HttpExchange exchange, JCustosSubject subject) throws IOException {
    Optional<User> existing = userFromPath(exchange);
    if (existing.isEmpty()) {
      Router.respond(exchange, HttpStatus.NOT_FOUND.code(), HttpStatus.NOT_FOUND.reason());
      return;
    }
    if (isLastAdministrator(existing.get())) {
      Router.respondJson(exchange, HttpStatus.CONFLICT.code(),
          Json.encode(Map.of("error", "the last administrator cannot be deleted")));
      return;
    }
    Result<User, UserDirectoryError> deleted;
    try {
      deleted = UserDirectoryProvider.directory()
          .deleteUser(existing.get().id(), subject.subjectId());
    } catch (RuntimeException | Error failure) {
      // SB77: the account stays when its deletion cannot be stored, but the
      // administrator meant to remove it - its tokens end all the same
      TokenStore.INSTANCE.revokeAllOf(existing.get().id());
      VersionBumper.bump(existing.get());
      throw failure;
    }
    if (refused(exchange, deleted, "the last administrator cannot be deleted")) {
      return;
    }
    VersionBumper.bump(existing.get());
    TokenStore.INSTANCE.revokeAllOf(existing.get().id());
    Router.respondJson(exchange, HttpStatus.OK.code(), "{\"ok\":true}");
  }

  @RequiresPermission("admin:roles")
  public static void assignRole(HttpExchange exchange, JCustosSubject subject) throws IOException {
    Optional<User> existing = userFromPath(exchange);
    Optional<AuthorizationRole> role = roleFromPath(exchange);
    if (existing.isEmpty() || role.isEmpty()) {
      Router.respond(exchange, HttpStatus.NOT_FOUND.code(), HttpStatus.NOT_FOUND.reason());
      return;
    }
    Result<User, UserDirectoryError> assigned = UserDirectoryProvider.directory()
        .assignRole(existing.get().id(), role.get(), subject.subjectId());
    if (refused(exchange, assigned, KEEP_AN_ADMINISTRATOR)) {
      return;
    }
    VersionBumper.bump(existing.get());
    Router.respondJson(exchange, HttpStatus.OK.code(), "{\"ok\":true}");
  }

  @RequiresPermission("admin:roles")
  public static void revokeRole(HttpExchange exchange, JCustosSubject subject) throws IOException {
    Optional<User> existing = userFromPath(exchange);
    Optional<AuthorizationRole> role = roleFromPath(exchange);
    if (existing.isEmpty() || role.isEmpty()) {
      Router.respond(exchange, HttpStatus.NOT_FOUND.code(), HttpStatus.NOT_FOUND.reason());
      return;
    }
    if (role.get() == AuthorizationRole.ADMIN && isLastAdministrator(existing.get())) {
      Router.respondJson(exchange, HttpStatus.CONFLICT.code(),
          Json.encode(Map.of("error", "the last administrator cannot lose the ADMIN role")));
      return;
    }
    Result<User, UserDirectoryError> revoked = UserDirectoryProvider.directory()
        .revokeRole(existing.get().id(), role.get(), subject.subjectId());
    if (refused(exchange, revoked, "the last administrator cannot lose the ADMIN role")) {
      return;
    }
    VersionBumper.bump(existing.get());
    Router.respondJson(exchange, HttpStatus.OK.code(), "{\"ok\":true}");
  }

  private static boolean isLastAdministrator(User user) {
    return user.roles().contains(AuthorizationRole.ADMIN)
        && UserDirectoryProvider.directory().all()
            .filter(u -> u.roles().contains(AuthorizationRole.ADMIN))
            .count() <= 1;
  }

  /**
   * Answers a refusal of the directory and returns {@code true}, or returns
   * {@code false} for a success. A taken name or id and the last
   * administrator answer 409, an account that vanished meanwhile 404.
   */
  private static boolean refused(HttpExchange exchange, Result<User, UserDirectoryError> result,
                                 String lastAdministratorMessage) throws IOException {
    Optional<UserDirectoryError> error = result.fold(user -> Optional.empty(), Optional::of);
    if (error.isEmpty()) {
      return false;
    }
    if (error.get() == UserDirectoryError.UNKNOWN_USER) {
      Router.respond(exchange, HttpStatus.NOT_FOUND.code(), HttpStatus.NOT_FOUND.reason());
      return true;
    }
    String message = error.get() == UserDirectoryError.LAST_ADMINISTRATOR
        ? lastAdministratorMessage
        : "user already exists";
    Router.respondJson(exchange, HttpStatus.CONFLICT.code(), Json.encode(Map.of("error", message)));
    return true;
  }

  private static Map<String, Object> project(User user) {
    Map<String, Object> out = new LinkedHashMap<>();
    out.put("id", user.id());
    out.put("name", user.name());
    out.put("roles", user.roles().stream().map(Enum::name).sorted().toList());
    return out;
  }

  /** The user named by the {@code {id}} path variable. */
  private static Optional<User> userFromPath(HttpExchange exchange) {
    try {
      return UserDirectoryProvider.directory()
          .findById(Long.parseLong(Router.pathVariable(exchange, "id")));
    } catch (NumberFormatException e) {
      return Optional.empty();
    }
  }

  /** The role named by the {@code {role}} path variable. */
  private static Optional<AuthorizationRole> roleFromPath(HttpExchange exchange) {
    String raw = Router.pathVariable(exchange, "role");
    if (raw == null) return Optional.empty();
    try {
      return Optional.of(AuthorizationRole.valueOf(raw));
    } catch (IllegalArgumentException e) {
      return Optional.empty();
    }
  }

  /**
   * SL091 (CWE-521, since 00.87.00): the reason the password of a new account
   * or a password change is refused, empty when it passes
   * {@link BootstrapBuilder#accountPasswordPolicy()} - at least
   * {@link BootstrapBuilder#MIN_PASSWORD_LENGTH} code points and the checks
   * every bootstrap extension adds. The copy of the password the check sees
   * is wiped afterwards.
   */
  private static Optional<String> passwordRefusal(String password) {
    char[] candidate = password.toCharArray();
    try {
      PasswordPolicy.PasswordPolicyResult verdict =
          BootstrapBuilder.accountPasswordPolicy().validate(candidate);
      return verdict instanceof PasswordPolicy.PasswordPolicyResult.Violation violation
          ? Optional.of(violation.reason())
          : Optional.empty();
    } finally {
      Arrays.fill(candidate, '\0');
    }
  }

  /** Answers {@code 422} with the reason when the password is refused (SL091). */
  private static boolean refusedPassword(HttpExchange exchange, String password)
      throws IOException {
    Optional<String> refusal = passwordRefusal(password);
    if (refusal.isEmpty()) {
      return false;
    }
    Router.respondJson(exchange, HttpStatus.UNPROCESSABLE_CONTENT.code(),
        Json.encode(Map.of("error", refusal.get())));
    return true;
  }
}
