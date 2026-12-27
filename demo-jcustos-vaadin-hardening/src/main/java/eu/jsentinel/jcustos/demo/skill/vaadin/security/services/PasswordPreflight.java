package eu.jsentinel.jcustos.demo.skill.vaadin.security.services;

import eu.jsentinel.jcustos.credential.compromised.CheckFailurePolicy;
import eu.jsentinel.jcustos.credential.compromised.CompositeCompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordResult;
import eu.jsentinel.jcustos.credential.compromised.LocalBlocklistCompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.secret.SecretValue;

import java.net.URI;
import java.time.Duration;
import java.util.function.Function;
import java.util.stream.Stream;

/**
 * Password-acceptance check of the Vaadin layer: the "New user" dialog
 * of {@code AdminRolesView} runs it, and the first-administrator setup
 * through {@link PreflightPasswordPolicy}. The user directory itself does
 * not run it (SL061): code that creates accounts or sets passwords past
 * these paths calls {@link #isAcceptable(String)} itself.
 *
 * <p>One {@link CompositeCompromisedPasswordChecker} over two layers,
 * asked in this order:
 *
 * <ol>
 *   <li>A local blocklist for the top-N most-common passwords —
 *       fast, offline, always on. A password it lists never reaches
 *       the network.</li>
 *   <li>(online check enabled: true) an online k-anonymity range
 *       query against the HaveIBeenPwned API — the plain candidate
 *       never leaves the JVM, only the first 5 SHA-1 hex chars.</li>
 * </ol>
 *
 * <p>The first {@link CompromisedPasswordResult.Pwned} rejects the
 * password (generic message, never name the dictionary — CWE-209).
 *
 * <p>A failed HIBP query ({@link CompromisedPasswordResult.CheckFailed}) is
 * decided per path (SL095, CWE-636, CWE-778, since 00.87.00):
 *
 * <ul>
 *   <li>{@link #isAcceptable(String)} builds the composite with
 *       {@link CheckFailurePolicy#WARN}: the password counts as not listed,
 *       so a corporate firewall blocking the HIBP API does not block
 *       legitimate password changes, and every failed query is logged at
 *       WARN as {@code credential/compromised-check-failed}.</li>
 *   <li>{@link #screenFirstAdministrator(char[])} builds it with
 *       {@link CheckFailurePolicy#BLOCK} and answers the failure itself;
 *       {@link PreflightPasswordPolicy} refuses the first administrator's
 *       password then with "try again later". The set-up can be repeated.</li>
 * </ul>
 *
 * <p>Until 00.87.00 both used {@link CheckFailurePolicy#ALLOW}. {@code ALLOW}
 * is a choice that needs a reason.
 *
 * <p>The demo list is inline and only illustrates the layer; besides the
 * common short passwords it carries typical weak passwords of twelve and
 * more characters, which pass every length rule (SL095, CWE-521). jCustos
 * ships no list: a deployment loads a real one with
 * {@link LocalBlocklistCompromisedPasswordChecker#fromFile(java.nio.file.Path)}
 * (UTF-8, one password per line, {@code #} comments, bounded size).
 * {@code PasswordChangeService} and {@code PasswordResetService} take the
 * same composite through {@code withCompromisedPasswordCheck(...)}.
 *
 * <p>The first administrator's setup runs the preflight through
 * {@link PreflightPasswordPolicy} (JS-SEC-134), new users run it in
 * {@code AdminRolesView}.
 *
 * <p>The range query goes to the public HIBP endpoint
 * unless {@value #HIBP_ENDPOINT_PROPERTY} names another endpoint (HTTPS,
 * or HTTP on loopback with {@code -Djcustos.dev=true}) - a mirror inside the
 * company network, or the loopback server of a test.
 */
public final class PasswordPreflight {

  private static final LocalBlocklistCompromisedPasswordChecker LOCAL =
      LocalBlocklistCompromisedPasswordChecker.fromLines(Stream.of(
          "password", "password1", "password123",
          "qwerty", "qwerty123", "letmein",
          "admin", "admin123", "administrator",
          "welcome", "welcome1",
          "12345678", "123456789", "abc12345",
          "iloveyou", "monkey", "dragon",
          "hunter2", "trustno1",
          // SL095: weak passwords that pass a length rule of twelve characters
          "password1234", "password12345", "passwordpassword",
          "qwertyqwerty", "qwerty123456", "qwertyuiopasdf",
          "123456789012", "1234567890123", "111111111111",
          "administrator1", "administrator123", "adminadminadmin",
          "letmeinletmein", "welcome12345", "iloveyou1234"));

  /**
   * System property naming another HIBP range endpoint: a plain base URI - absolute, with a
   * host, without user info, query or fragment; a missing trailing {@code /} is added. Any
   * other form is refused with {@code hibp/endpoint-shape} (since 00.87.00, SL038).
   */
  public static final String HIBP_ENDPOINT_PROPERTY = "jcustos.demo.hibpEndpoint";

  // online check enabled: true - true activates it, false leaves it null (lambda skip)
  private static final Function<URI, CompromisedPasswordChecker> HIBP =
      endpoint -> eu.jsentinel.jcustos.credential.compromised.hibp.HaveIBeenPwnedCompromisedPasswordChecker
          .usingJdkHttpClient(endpoint != null ? endpoint
                  : eu.jsentinel.jcustos.credential.compromised.hibp.HaveIBeenPwnedCompromisedPasswordChecker.DEFAULT_ENDPOINT,
              Duration.ofSeconds(5));

  private PasswordPreflight() {
  }

  /**
   * Returns {@code true} if the candidate is acceptable. {@code false}
   * means a Pwned result from one of the layers — caller shows a
   * generic rejection message.
   */
  public static boolean isAcceptable(String candidate) {
    if (candidate == null || candidate.isEmpty()) {
      return false;
    }
    return !(checker(CheckFailurePolicy.WARN).check(SecretValue.ofString(candidate))
        instanceof CompromisedPasswordResult.Pwned);
  }

  /**
   * The verdict on the first administrator's password (SL095, CWE-521, CWE-636): the local
   * list, then HIBP with {@link CheckFailurePolicy#BLOCK}, so a query that failed comes back
   * as {@link CompromisedPasswordResult.CheckFailed} rather than as clean.
   *
   * @param candidate the password; not kept, the caller overwrites it
   * @return {@code Clean}, {@code Pwned}, or {@code CheckFailed} when HIBP could not judge it
   * @since 00.87.00
   */
  public static CompromisedPasswordResult screenFirstAdministrator(char[] candidate) {
    try (SecretValue secret = SecretValue.ofChars(candidate)) {
      return checker(CheckFailurePolicy.BLOCK).check(secret);
    }
  }

  /**
   * The local list first, then (if enabled) HIBP at the configured endpoint; a failed HIBP
   * query is decided by {@code onFailure} (SL095: {@code WARN} or {@code BLOCK}).
   */
  private static CompromisedPasswordChecker checker(CheckFailurePolicy onFailure) {
    if (HIBP == null) {
      return LOCAL;
    }
    return CompositeCompromisedPasswordChecker.of(onFailure,
        LOCAL, HIBP.apply(hibpEndpoint()));
  }

  /** @return the configured endpoint, or {@code null} for the public one */
  private static URI hibpEndpoint() {
    String configured = System.getProperty(HIBP_ENDPOINT_PROPERTY);
    return configured == null || configured.isBlank() ? null : URI.create(configured);
  }
}
