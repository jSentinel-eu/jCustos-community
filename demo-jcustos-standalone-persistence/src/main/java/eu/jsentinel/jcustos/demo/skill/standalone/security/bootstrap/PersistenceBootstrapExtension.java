package eu.jsentinel.jcustos.demo.skill.standalone.security.bootstrap;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfigurationLoader;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.StoreBackedLoginAttemptPolicy;
import eu.jsentinel.jcustos.dx.bootstrap.AuditBootstrap;
import eu.jsentinel.jcustos.dx.bootstrap.SessionBootstrap;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;

import java.time.Clock;
import java.util.Optional;

/**
 * Persistence-layer extension for the standalone CLI. Contributes
 * Eclipse-Store storeBacked audit + session stores and a login throttle
 * that counts in the framework storage.
 *
 * <p>SB80 (CWE-307): the accounts of this layer outlive the process, and
 * a CLI is started once per login. The resolver's default throttle keeps
 * its counters in the heap, so every start began at zero and no account
 * was ever locked. The {@link StoreBackedLoginAttemptPolicy} over
 * {@code loginAttemptStore()} keeps failures and lockouts across
 * restarts; a counter is forgotten once no failure has been recorded for
 * a full window. Its limits come from
 * {@code security.login.attempts.*} / {@code SECURITY_LOGIN_ATTEMPTS_*}
 * like those of the default. The lockout is flat (no progressive
 * backoff), see {@link StoreBackedLoginAttemptPolicy}.
 *
 * <p>The storage is opened when the bootstrap chain asks for it, not
 * when the class is loaded, so a test can install its own storage
 * first. The first-admin bootstrap ({@link BootstrapWiring}) is built by
 * {@code Main} after {@code install()}, when the credential pipeline is
 * known (JS-SEC-134).
 */
public final class PersistenceBootstrapExtension implements BootstrapExtension {

  private static volatile Clock clock;

  @Override
  public void contributeAudit(AuditBootstrap a) {
    a.storeBacked(JCustosStorageProvider.framework().auditEventStore()).logging();
  }

  @Override
  public void contributeSessions(SessionBootstrap s) {
    s.storeBacked(JCustosStorageProvider.framework().sessionStore());
  }

  @Override
  public Optional<LoginAttemptPolicy> loginAttemptPolicy() {
    Clock current = clock;
    return Optional.of(new StoreBackedLoginAttemptPolicy(
        JCustosStorageProvider.framework().loginAttemptStore(),
        new LoginAttemptConfigurationLoader().loadLimits(),
        TenantId.DEFAULT,
        current == null ? Clock.systemUTC() : current,
        SubjectKeyCanonicalizer.defaults(),
        null));
  }

  /**
   * Test seam — the clock of the login throttle for policies built from
   * now on; {@code null} restores the system clock.
   */
  public static void useClock(Clock replacement) {
    clock = replacement;
  }

  @Override
  public int order() {
    return 10;
  }
}
