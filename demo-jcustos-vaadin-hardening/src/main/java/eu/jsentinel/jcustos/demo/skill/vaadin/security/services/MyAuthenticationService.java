package eu.jsentinel.jcustos.demo.skill.vaadin.security.services;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LoginSucceeded;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.autoservice.api.JCustosAutoService;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.Credentials;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.User;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.net.vaadin.VaadinClientAddress;

import java.time.Clock;
import java.time.Instant;
import java.util.Optional;

/**
 * SPI-registered via {@link JCustosAutoService @JCustosAutoService}
 * — the annotation processor produces the matching
 * {@code META-INF/services/eu.jsentinel.jcustos.authentication.AuthenticationService}
 * entry at compile time. No hand-written service file required.
 *
 * <p>The login throttle is not consulted here. Since 00.84.00 the library
 * {@code LoginView} runs the complete {@code LoginAttemptPolicy} protocol
 * around {@link #checkCredentials(Credentials)} (JS-SEC-124): it asks before
 * the call and reports success, failure or "no verdict" afterwards. A second
 * call from this service would reserve and count every attempt twice.
 */
@JCustosAutoService(AuthenticationService.class)
public class MyAuthenticationService
    implements AuthenticationService<Credentials, User>, HasLogger {

  @Override
  public boolean checkCredentials(Credentials credentials) {
    return authenticate(credentials).isPresent();
  }

  /**
   * Checks the credentials and returns the user they belong to, from one directory read and
   * one key derivation (SB40, CWE-367). The login view binds exactly this user: checking the
   * password first and looking the user up a second time would run the derivation twice and
   * bind whatever the second read saw, even an account deleted or a role revoked in between.
   * A successful check is audited as {@code LoginSucceeded}.
   *
   * @param credentials the credentials to check; {@code null} fails
   * @return the user as the directory holds it after the check, or empty when the
   *     credentials are wrong or the account went away during the check
   * @throws eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException
   *     when the password could not be checked (JS-SEC-126)
   * @since 00.84.30
   */
  public Optional<User> authenticate(Credentials credentials) {
    if (credentials == null) {
      return Optional.empty();
    }
    Optional<User> user = UserDirectoryProvider.directory().findByCredentials(credentials);
    if (user.isPresent()) {
      auditLoginSucceeded(credentials.username(), currentClientAddress());
    }
    return user;
  }

  @Override
  public User loadSubject(Credentials credentials) {
    return UserDirectoryProvider.directory().findByCredentials(credentials).orElse(null);
  }

  @Override
  public Class<User> subjectType() {
    return User.class;
  }

  private static void auditLoginSucceeded(String username, String clientAddress) {
    JCustosAuditService sink = JCustosServiceResolver.securityAuditService();
    try {
      sink.publish(new LoginSucceeded(
          Instant.now(Clock.systemUTC()), username, clientAddress, null));
    } catch (RuntimeException ignored) {
      // never block a successful login because the audit sink failed
    }
  }

  /** JS-SEC-061: resolved through the registered ClientAddressResolver, never getRemoteAddr() directly. */
  private static String currentClientAddress() {
    return VaadinClientAddress.current().orElse(null);
  }
}
