package eu.jsentinel.jcustos.demo.skill.standalone.security.services;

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
 * Password-acceptance check of the user directory (SL061): it is part
 * of {@code BootstrapBuilder.accountPasswordPolicy()}, through
 * {@code HardeningBootstrapExtension.initialAdminPasswordPolicy(...)},
 * so {@code UserDirectory.addUser} applies it to every account it
 * creates, and the first-administrator bootstrap to the first
 * administrator. A password hash stored past the directory's policy -
 * {@code registerWithHashedPassword}, reserved to that bootstrap - is
 * not checked here again; code that changes a password calls
 * {@link #policy(PasswordPolicy)} itself.
 *
 * <p>One {@link CompositeCompromisedPasswordChecker} over two layers,
 * asked in this order:
 *
 * <ol>
 *   <li>A local blocklist for the top-N most-common passwords —
 *       fast, offline, always on. A password it lists never reaches
 *       the network.</li>
 *   <li>(if true=true) an online k-anonymity range
 *       query against the HaveIBeenPwned API — the plain candidate
 *       never leaves the JVM, only the first 5 SHA-1 hex chars.</li>
 * </ol>
 *
 * <p>The first {@link CompromisedPasswordResult.Pwned} rejects the
 * password (generic message, never name the dictionary — CWE-209).
 *
 * <p>A failed HIBP query ({@link CompromisedPasswordResult.CheckFailed})
 * counts as clean: the composite is built with
 * {@link CheckFailurePolicy#ALLOW} — fail-open by design (CWE-359), so a
 * corporate firewall blocking the HIBP API does not block legitimate
 * password changes. A deployment that would rather refuse while the
 * check is unavailable builds it with {@link CheckFailurePolicy#BLOCK}
 * and refuses on {@code CheckFailed} as well.
 *
 * <p>The demo list is inline. jCustos ships no list: a deployment loads
 * its own with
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
          "hunter2", "trustno1"));

  private static volatile CompromisedPasswordChecker checker = compose(defaultOnlineChecker());

  /** Generic reason shown for a rejected password; never names the list (CWE-209). */
  public static final String REJECTION_REASON = "password rejected: on a known-bad list";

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
    return isAcceptable(SecretValue.ofString(candidate));
  }

  /**
   * The preflight as a {@link PasswordPolicy} on top of {@code base}: a
   * password has to pass {@code base} and the preflight. The first-admin
   * bootstrap uses it, so the most privileged account is held to the same
   * standard as every user created later (JS-SEC-134).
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
   * Test seam — replaces the online checker ({@code null} restores the
   * default), so tests do not call the HaveIBeenPwned API.
   */
  public static void useOnlineChecker(CompromisedPasswordChecker replacement) {
    checker = compose(replacement == null ? defaultOnlineChecker() : replacement);
  }

  private static boolean isAcceptable(SecretValue secret) {
    return !(checker.check(secret) instanceof CompromisedPasswordResult.Pwned);
  }

  /** The local list first, then the online checker; a failed online query counts as clean. */
  private static CompromisedPasswordChecker compose(CompromisedPasswordChecker online) {
    return online == null ? LOCAL
        : CompositeCompromisedPasswordChecker.of(CheckFailurePolicy.ALLOW, LOCAL, online);
  }

  // true=true → return the HIBP checker; false → return null (online check skipped)
  private static CompromisedPasswordChecker defaultOnlineChecker() {
    return eu.jsentinel.jcustos.credential.compromised.hibp.HaveIBeenPwnedCompromisedPasswordChecker
        .usingJdkHttpClient(
            eu.jsentinel.jcustos.credential.compromised.hibp.HaveIBeenPwnedCompromisedPasswordChecker.DEFAULT_ENDPOINT,
            Duration.ofSeconds(5));
  }
}
