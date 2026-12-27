package eu.jsentinel.jcustos.demo.skill.rest.security.services;

import eu.jsentinel.jcustos.bootstrap.PasswordPolicy;
import eu.jsentinel.jcustos.credential.compromised.CheckFailurePolicy;
import eu.jsentinel.jcustos.credential.compromised.CompositeCompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordResult;
import eu.jsentinel.jcustos.credential.compromised.LocalBlocklistCompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.secret.SecretValue;

import java.time.Duration;
import java.util.Objects;
import java.util.OptionalInt;
import java.util.stream.Stream;

/**
 * Password-acceptance check of the REST layer. {@code UsersHandler} runs
 * it on the password of a new account ({@code create}) and of a password
 * change ({@code changePassword}) as part of
 * {@code BootstrapBuilder.accountPasswordPolicy()}: the length rule of
 * {@code BootstrapBuilder.MIN_PASSWORD_LENGTH} first, then
 * {@link #policy(PasswordPolicy)} (SL091, since 00.87.00). The
 * first-administrator bootstrap runs
 * {@link #firstAdministratorPolicy(PasswordPolicy)} over the same length
 * rule, which also refuses while the breach check is unavailable (SL095).
 * The user directory itself runs neither (SL061): code that creates
 * accounts or sets passwords past these paths applies
 * {@code BootstrapBuilder.accountPasswordPolicy()} itself.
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
 *   <li>{@link #isAcceptable(String)} and {@link #policy(PasswordPolicy)} build
 *       the composite with {@link CheckFailurePolicy#WARN}: the password counts
 *       as not listed, so a corporate firewall blocking the HIBP API does not
 *       block legitimate password changes, and every failed query is logged at
 *       WARN as {@code credential/compromised-check-failed}, so a check that
 *       never runs does not go unnoticed.</li>
 *   <li>{@link #firstAdministratorPolicy(PasswordPolicy)} builds it with
 *       {@link CheckFailurePolicy#BLOCK}: the first administrator, the most
 *       privileged account, is refused with {@link #RETRY_LATER_REASON} while
 *       the check is unavailable. The set-up is interactive and can be
 *       repeated.</li>
 * </ul>
 *
 * <p>Until 00.87.00 both paths used {@link CheckFailurePolicy#ALLOW}, which
 * logged a failure at most once a minute (and until SL034 only at DEBUG
 * level), and the first administrator was created with a password that had
 * only passed the length rule. {@code ALLOW} is a choice that needs a reason.
 *
 * <p>The demo list is inline and only illustrates the layer: with the
 * enforced minimum length of twelve characters most of the
 * common short passwords never reach it, so it also carries typical weak
 * passwords of twelve and more characters (SL095, CWE-521). jCustos ships no
 * list: a deployment loads a real one with
 * {@link LocalBlocklistCompromisedPasswordChecker#fromFile(java.nio.file.Path)}
 * (UTF-8, one password per line, {@code #} comments, bounded size).
 * {@code PasswordChangeService} and {@code PasswordResetService} take the
 * same composite through {@code withCompromisedPasswordCheck(...)}.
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
          // SL095: weak passwords that pass the length rule of twelve characters
          "password1234", "password12345", "passwordpassword",
          "qwertyqwerty", "qwerty123456", "qwertyuiopasdf",
          "123456789012", "1234567890123", "111111111111",
          "administrator1", "administrator123", "adminadminadmin",
          "letmeinletmein", "welcome12345", "iloveyou1234"));

  private static volatile CompromisedPasswordChecker online = defaultOnlineChecker();
  private static volatile CompromisedPasswordChecker checker =
      compose(online, CheckFailurePolicy.WARN);
  private static volatile CompromisedPasswordChecker strictChecker =
      compose(online, CheckFailurePolicy.BLOCK);

  /** Generic reason shown for a rejected password; never names the list (CWE-209). */
  public static final String REJECTION_REASON = "password rejected: on a known-bad list";

  /**
   * Reason shown when {@link #firstAdministratorPolicy(PasswordPolicy)} refuses a password
   * because the breach check could not run (SL095): the password is not known to be bad, the
   * set-up is to be repeated later.
   *
   * @since 00.87.00
   */
  public static final String RETRY_LATER_REASON =
      "password not accepted: the breach check is unavailable, try again later";

  private PasswordPreflight() {
  }

  /**
   * Returns {@code true} if the candidate is acceptable to the lists alone.
   * {@code false} means a Pwned result from one of the layers — caller shows a
   * generic rejection message. It applies no length rule; an account password
   * goes through {@code BootstrapBuilder.accountPasswordPolicy()} (SL091).
   */
  public static boolean isAcceptable(String candidate) {
    if (candidate == null || candidate.isEmpty()) {
      return false;
    }
    return isAcceptable(SecretValue.ofString(candidate));
  }

  /**
   * The preflight as a {@link PasswordPolicy} on top of {@code base}: a
   * password has to pass {@code base} and the preflight, with
   * {@link CheckFailurePolicy#WARN} for a failed online query. The
   * {@code HardeningBootstrapExtension} contributes it as the account policy,
   * so every account {@code UsersHandler} creates or changes passes the length
   * rule and the lists (SL091). The first administrator is held to
   * {@link #firstAdministratorPolicy(PasswordPolicy)}, the same rules with
   * {@link CheckFailurePolicy#BLOCK} (SL095); until 00.87.00 this Javadoc
   * claimed the first-admin bootstrap used this policy and the user API the
   * same standard, while the user API ran no length rule at all.
   */
  public static PasswordPolicy policy(PasswordPolicy base) {
    Objects.requireNonNull(base, "base");
    return new PasswordPolicy() {
      @Override
      public PasswordPolicyResult validate(char[] password) {
        PasswordPolicyResult first = base.validate(password);
        if (!first.valid()) {
          return first;
        }
        if (password == null || password.length == 0
            || !isAcceptable(SecretValue.ofChars(password))) {
          return PasswordPolicyResult.violation(REJECTION_REASON);
        }
        return PasswordPolicyResult.ok();
      }

      @Override
      public OptionalInt minLength() {
        return base.minLength();
      }
    };
  }

  /**
   * The preflight for the first administrator (SL095, CWE-521, CWE-636): {@code base}, then
   * the local list and the online checker with {@link CheckFailurePolicy#BLOCK}. A listed
   * password is refused with {@link #REJECTION_REASON}; a password the online checker could not
   * judge is refused with {@link #RETRY_LATER_REASON}, so the most privileged account is never
   * created on the length rule alone while the breach check is unavailable.
   *
   * @param base the length rule and every other rule below the preflight; non-null
   * @return the policy
   * @since 00.87.00
   */
  public static PasswordPolicy firstAdministratorPolicy(PasswordPolicy base) {
    Objects.requireNonNull(base, "base");
    return new PasswordPolicy() {
      @Override
      public PasswordPolicyResult validate(char[] password) {
        PasswordPolicyResult first = base.validate(password);
        if (!first.valid()) {
          return first;
        }
        if (password == null || password.length == 0) {
          return PasswordPolicyResult.violation(REJECTION_REASON);
        }
        CompromisedPasswordResult verdict;
        try (SecretValue secret = SecretValue.ofChars(password)) {
          verdict = strictChecker.check(secret);
        }
        return switch (verdict) {
          case CompromisedPasswordResult.Pwned ignored ->
              PasswordPolicyResult.violation(REJECTION_REASON);
          case CompromisedPasswordResult.CheckFailed ignored ->
              PasswordPolicyResult.violation(RETRY_LATER_REASON);
          case CompromisedPasswordResult.Clean ignored -> PasswordPolicyResult.ok();
        };
      }

      @Override
      public OptionalInt minLength() {
        return base.minLength();
      }
    };
  }

  /**
   * Test seam — replaces the online checker ({@code null} restores the
   * default), so tests do not call the HaveIBeenPwned API.
   */
  public static void useOnlineChecker(CompromisedPasswordChecker replacement) {
    CompromisedPasswordChecker installed =
        replacement == null ? defaultOnlineChecker() : replacement;
    online = installed;
    checker = compose(installed, CheckFailurePolicy.WARN);
    strictChecker = compose(installed, CheckFailurePolicy.BLOCK);
  }

  private static boolean isAcceptable(SecretValue secret) {
    return !(checker.check(secret) instanceof CompromisedPasswordResult.Pwned);
  }

  /**
   * The local list first, then the online checker; a failed online query is decided by
   * {@code onFailure} (SL095: {@code WARN} or {@code BLOCK}, never a silent {@code ALLOW}).
   */
  private static CompromisedPasswordChecker compose(CompromisedPasswordChecker online,
                                                    CheckFailurePolicy onFailure) {
    return online == null ? LOCAL
        : CompositeCompromisedPasswordChecker.of(onFailure, LOCAL, online);
  }

  // online check enabled: true - true returns the HIBP checker, false returns null
  private static CompromisedPasswordChecker defaultOnlineChecker() {
    return eu.jsentinel.jcustos.credential.compromised.hibp.HaveIBeenPwnedCompromisedPasswordChecker
        .usingJdkHttpClient(
            eu.jsentinel.jcustos.credential.compromised.hibp.HaveIBeenPwnedCompromisedPasswordChecker.DEFAULT_ENDPOINT,
            Duration.ofSeconds(5));
  }
}
