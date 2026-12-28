package eu.jsentinel.jcustos.demo.skill.vaadin.security.services;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.bootstrap.PasswordPolicy;
import eu.jsentinel.jcustos.credential.compromised.CheckFailurePolicy;
import eu.jsentinel.jcustos.credential.compromised.CompositeCompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordResult;
import eu.jsentinel.jcustos.credential.compromised.LocalBlocklistCompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.secret.SecretValue;

import java.net.URI;
import java.util.function.Function;
import java.util.stream.Stream;

/**
 * Password-acceptance check of the Vaadin layer. It runs for every account
 * the user directory creates - {@code UserDirectory.createUser}, which the
 * "New user" dialog of {@code AdminRolesView} calls, applies the account
 * policy {@link PreflightPasswordPolicy#forAccounts(PasswordPolicy)} with the
 * minimum length of {@code BootstrapBuilder.MIN_PASSWORD_LENGTH} (SL066) -
 * and for the first-administrator setup through {@link PreflightPasswordPolicy}.
 * The minimum length lies in those policies, not here. Code that sets a
 * password past both paths ({@code UserDirectory.addUser},
 * {@code registerWithHashedPassword}) has to apply the policy itself
 * (SL061).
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
 * <p>The online layer is switched by {@link #HIBP_ENABLED} (SL088, CWE-684,
 * CWE-201, since 00.87.00), the slot {@code HIBP_ENABLED} of the skill. This
 * class names no type of {@code jCustos-credentials-hibp}: the range query
 * lives in {@code HibpPreflight}, rendered with the dependency only when the
 * check is enabled, and is loaded by its fixed name. With {@code false} the
 * preflight is the local list alone, compiles without the dependency and
 * sends nothing to the HIBP API. With {@code true} and no
 * {@code HibpPreflight} the class refuses to load
 * ({@value #HIBP_LAYER_MISSING}) instead of dropping the check silently.
 * Until 00.87.00 the switch existed only in a comment: every rendering
 * queried the API, and leaving out the dependency as documented broke the
 * build.
 *
 * <p>The first {@link CompromisedPasswordResult.Pwned} rejects the
 * password (generic message, never name the dictionary — CWE-209).
 *
 * <p>A failed HIBP query ({@link CompromisedPasswordResult.CheckFailed}) is
 * decided per path (SL095, CWE-636, CWE-778, since 00.87.00):
 *
 * <ul>
 *   <li>{@link #screenAccount(char[])} and {@link #isAcceptable(String)} build the composite
 *       with {@link CheckFailurePolicy#WARN}: the password counts as not listed,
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
 * is a choice that needs a reason. A deployment that must not create an
 * account while the breach check is unavailable builds the account policy
 * on {@link CheckFailurePolicy#BLOCK} as well.
 *
 * <p>The demo list is inline and only illustrates the layer; besides the
 * common short passwords it carries typical weak passwords of twelve and
 * more characters, which pass every length rule (SL095, CWE-521). jCustos
 * ships no list: a deployment loads a real one with
 * {@link LocalBlocklistCompromisedPasswordChecker#fromFile(java.nio.file.Path)}
 * (UTF-8, one password per line, {@code #} comments, bounded size, writable only by
 * its owner - since 00.87.00 a list group or others can change is refused).
 * {@code PasswordChangeService} and {@code PasswordResetService} take the
 * same composite through {@code withCompromisedPasswordCheck(...)}.
 *
 * <p>The first administrator's setup runs the preflight through
 * {@link PreflightPasswordPolicy} (JS-SEC-134), new users through the
 * directory's account policy (SL066). Until 00.87.00 {@code AdminRolesView}
 * called {@link #isAcceptable(String)} itself, and a password of two
 * characters passed whenever the breach check did not answer.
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

  /**
   * Whether the online layer runs - the slot {@code HIBP_ENABLED} of the skill (SL088). With
   * {@code false} {@link #checker(CheckFailurePolicy)} is the local list alone.
   */
  static final boolean HIBP_ENABLED = true;

  /** Simple name of the online layer's class in this package, rendered from {@code HibpPreflight.java.tmpl}. */
  static final String HIBP_LAYER = "HibpPreflight";

  /** Error code of an enabled online check whose layer cannot be loaded (SL088). */
  static final String HIBP_LAYER_MISSING = "hibp/preflight-layer-missing";

  /** The online layer, or {@code null} when the online check is off. */
  private static final Function<URI, CompromisedPasswordChecker> HIBP =
      HIBP_ENABLED ? onlineLayer() : null;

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
   * The verdict on the password of an account the user directory creates (SL066): the local
   * list, then HIBP with {@link CheckFailurePolicy#WARN}, so a query that failed is logged and
   * the password counts as not listed.
   *
   * @param candidate the password; not kept, the caller overwrites it
   * @return {@code Clean} or {@code Pwned}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static CompromisedPasswordResult screenAccount(char[] candidate) {
    try (SecretValue secret = SecretValue.ofChars(candidate)) {
      return checker(CheckFailurePolicy.WARN).check(secret);
    }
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

  /**
   * Loads the online layer by its fixed name - never a name from configuration or input - so
   * this class compiles without {@code jCustos-credentials-hibp} (SL088). An enabled check whose
   * layer is missing refuses to load the class: the operator asked for the check, and a preflight
   * without it would pass the passwords it was meant to screen.
   */
  @SuppressWarnings("unchecked")
  private static Function<URI, CompromisedPasswordChecker> onlineLayer() {
    String name = PasswordPreflight.class.getPackageName() + "." + HIBP_LAYER;
    try {
      return (Function<URI, CompromisedPasswordChecker>) Class
          .forName(name, true, PasswordPreflight.class.getClassLoader())
          .getDeclaredConstructor().newInstance();
    } catch (ReflectiveOperationException | LinkageError | ClassCastException missing) {
      throw new IllegalStateException(HIBP_LAYER_MISSING + ": the online check is enabled, but "
          + name + " cannot be loaded (" + missing.getClass().getName() + "); render "
          + "HibpPreflight.java.tmpl and add jCustos-credentials-hibp, or render "
          + "HIBP_ENABLED=false", missing);
    }
  }

  /** @return the configured endpoint, or {@code null} for the public one */
  private static URI hibpEndpoint() {
    String configured = System.getProperty(HIBP_ENDPOINT_PROPERTY);
    return configured == null || configured.isBlank() ? null : URI.create(configured);
  }
}
