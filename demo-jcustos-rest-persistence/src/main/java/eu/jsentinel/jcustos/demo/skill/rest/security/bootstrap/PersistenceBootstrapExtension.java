package eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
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
 * Persistence-layer extension. Contributes Eclipse-Store-backed
 * audit + session stores to the layer-1 bootstrap chain.
 *
 * <p>Registered via
 * {@code META-INF/services/eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.BootstrapExtension}.
 * Loaded by {@code BootstrapBuilder.apply(...)} together with every
 * other registered extension; the contributions stack additively on
 * the same {@code .audit / .sessions / .credentials} sub-builders,
 * so hardening (or any later layer) can configure further aspects
 * without overwriting these.
 *
 * <p>The storage is opened when the bootstrap chain asks for it, not
 * when the class is loaded, so a test can install its own storage
 * first. The first-admin bootstrap ({@link BootstrapWiring}) is built by
 * the server after {@code install()}, when the credential pipeline is
 * known.
 *
 * <p>Login throttle (SL099, CWE-307, since 00.87.00): the counters live in
 * the framework storage ({@link #loginAttemptPolicy()}), next to the
 * sessions, so a restart no longer forgets a lockout. Until 00.87.00 the
 * login used the resolver default, an {@code InMemoryLoginAttemptPolicy},
 * beside store-backed sessions - which {@code PRODUCTION} and {@code STRICT}
 * report as {@code bruteforce/in-memory-with-shared-sessions}.
 */
public final class PersistenceBootstrapExtension implements BootstrapExtension {

  private static volatile Clock clock;

  @Override
  public void contributeAudit(AuditBootstrap a) {
    a.storeBacked(JCustosStorageProvider.framework().auditEventStore()).logging();
  }

  @Override
  public void contributeSessions(SessionBootstrap s) {
    // JS-SEC-131: the REST filters consult this store on every request.
    s.storeBacked(JCustosStorageProvider.framework().sessionStore());
  }

  /**
   * A {@link StoreBackedLoginAttemptPolicy} over the framework storage's
   * {@code loginAttemptStore()} with the limits of
   * {@link LoginAttemptConfigurationLoader} (SL099).
   */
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
   * Test seam — the clock of the login throttle for policies built from now
   * on; {@code null} restores the system clock.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static void useClock(Clock replacement) {
    clock = replacement;
  }

  @Override
  public int order() {
    return 10;
  }
}
