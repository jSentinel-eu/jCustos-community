package eu.jsentinel.jcustos.demo.skill.standalone.security.services;

import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.compromised.hibp.HaveIBeenPwnedCompromisedPasswordChecker;

import java.net.URI;
import java.time.Duration;
import java.util.function.Function;

/**
 * The online layer of {@link PasswordPreflight}: a k-anonymity range query against the
 * HaveIBeenPwned API, which sends the first five hex characters of the password's SHA-1 value
 * and never the password. It is the only class of the project that names a type of
 * {@code jCustos-credentials-hibp} (SL088, CWE-684, CWE-201, since 00.87.00).
 *
 * <p>Render it, and merge {@code pom-snippet-hibp.xml.tmpl}, only when the slot
 * {@code HIBP_ENABLED} is {@code true}. {@link PasswordPreflight} loads it by its fixed name and
 * refuses to load without it while the check is enabled. With {@code false} neither this class
 * nor the dependency is rendered, and no password-derived value leaves the JVM.
 */
final class HibpPreflight implements Function<URI, CompromisedPasswordChecker> {

  /** Budget of one range query; a query that takes longer counts as failed. */
  private static final Duration TIMEOUT = Duration.ofSeconds(5);

  HibpPreflight() {
  }

  /**
   * @param endpoint the range endpoint, or {@code null} for the public HIBP API; the checker
   *                 refuses an endpoint that is neither {@code https} nor, with
   *                 {@code -Djcustos.dev=true}, {@code http} on loopback
   * @return the range checker
   */
  @Override
  public CompromisedPasswordChecker apply(URI endpoint) {
    return HaveIBeenPwnedCompromisedPasswordChecker.usingJdkHttpClient(
        endpoint != null ? endpoint : HaveIBeenPwnedCompromisedPasswordChecker.DEFAULT_ENDPOINT,
        TIMEOUT);
  }
}
