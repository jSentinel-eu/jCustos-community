/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 */
package eu.jsentinel.jcustos.demo.app.security.model;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bootstrap.MinimumLengthPasswordPolicy;
import eu.jsentinel.jcustos.bootstrap.PasswordPolicy.PasswordPolicyResult;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordResult;
import eu.jsentinel.jcustos.credential.compromised.LocalBlocklistCompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.input.ContextAwarePasswordValidator;
import eu.jsentinel.jcustos.credential.input.PasswordContext;
import eu.jsentinel.jcustos.credential.input.PasswordInputPolicy;
import eu.jsentinel.jcustos.credential.input.PasswordInputValidationResult;
import eu.jsentinel.jcustos.credential.input.PasswordInputViolation;
import eu.jsentinel.jcustos.credential.secret.SecretValue;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * The password chain of the demo, one building block for every way an account gets a password
 * (SL064, CWE-521): the first administrator in {@code SetupView} and every further account the
 * role administration creates through
 * {@link DemoUserDirectory#createUser(String, String, String, java.util.Set,
 * eu.jsentinel.jcustos.logout.SubjectId)}.
 * <ol>
 *   <li>{@link ContextAwarePasswordValidator} with {@link PasswordInputPolicy#asvsLevel1()}
 *       (at least 12 code points) and a {@link PasswordContext} of user name, e-mail address
 *       and display name - a password that contains one of them is refused;</li>
 *   <li>{@link LocalBlocklistCompromisedPasswordChecker} with the demo's list of known-bad
 *       passwords; the refusal never names the list (CWE-209);</li>
 *   <li>{@link MinimumLengthPasswordPolicy} with {@link #MINIMUM_LENGTH}, the length the
 *       bootstrap service enforces for the first administrator as well.</li>
 * </ol>
 * Until 00.87.00 only the first administrator ran through this chain; the dialog "Create user"
 * of the role administration accepted every non-empty password, also for further
 * administrators.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class DemoPasswordPreflight {

  /**
   * The minimum password length of the demo, in characters - the one value the bootstrap
   * service ({@code BootstrapWiring}) and this preflight share.
   */
  public static final int MINIMUM_LENGTH = 8;

  /**
   * A display name shorter than this is not used as a forbidden term: one or two letters would
   * forbid almost every password.
   */
  static final int MINIMUM_DISPLAY_NAME_TERM = 4;

  /** The generic refusal of a password on the block list; it never names the list (CWE-209). */
  public static final String COMPROMISED_MESSAGE =
      "Password rejected: this password is on a known-bad list. Choose another.";

  /** Refusal prefix of the input policy; the violation follows in plain words. */
  static final String INPUT_REJECTED_PREFIX = "Password rejected: ";

  private static final ContextAwarePasswordValidator INPUT_VALIDATOR =
      new ContextAwarePasswordValidator();
  private static final PasswordInputPolicy INPUT_POLICY = PasswordInputPolicy.asvsLevel1();
  private static final CompromisedPasswordChecker COMPROMISED_CHECKER =
      new LocalBlocklistCompromisedPasswordChecker(List.of(
          "password", "password1", "password123",
          "qwerty", "qwerty123", "letmein",
          "admin", "admin123", "administrator",
          "welcome", "welcome1",
          "12345678", "123456789", "abc12345",
          "iloveyou", "monkey", "dragon",
          "hunter2", "trustno1"));
  private static final MinimumLengthPasswordPolicy LENGTH_POLICY =
      new MinimumLengthPasswordPolicy(MINIMUM_LENGTH);

  private DemoPasswordPreflight() {
  }

  /**
   * Why the preflight refused a password.
   *
   * @param message what the user is told; names the rule that failed, never the block list
   *                and never the password
   */
  public record PasswordRejection(String message) {

    public PasswordRejection {
      Objects.requireNonNull(message, "message");
    }
  }

  /**
   * Runs the chain over {@code password}.
   *
   * @param username    the account's user name; non-blank
   * @param email       the e-mail address, or {@code null}
   * @param displayName the display name, or {@code null}; used as a forbidden term from
   *                    {@value #MINIMUM_DISPLAY_NAME_TERM} characters on
   * @param password    the password; non-null
   * @return {@code password} when it passes, otherwise the first refusal
   */
  public static Result<String, PasswordRejection> check(String username, String email,
                                                        String displayName, String password) {
    Objects.requireNonNull(username, "username");
    Objects.requireNonNull(password, "password");
    Set<String> terms = displayName != null
        && displayName.strip().length() >= MINIMUM_DISPLAY_NAME_TERM
        ? Set.of(displayName.strip()) : Set.of();
    PasswordContext context = PasswordContext.fromEmail(username, email, TenantId.DEFAULT, terms);
    PasswordInputValidationResult input = INPUT_VALIDATOR.validate(
        SecretValue.ofString(password), INPUT_POLICY, context);
    if (input instanceof PasswordInputValidationResult.Rejected(PasswordInputViolation violation)) {
      return Result.failure(new PasswordRejection(INPUT_REJECTED_PREFIX + humanise(violation)));
    }
    if (COMPROMISED_CHECKER.check(SecretValue.ofString(password))
        instanceof CompromisedPasswordResult.Pwned) {
      return Result.failure(new PasswordRejection(COMPROMISED_MESSAGE));
    }
    char[] raw = password.toCharArray();
    try {
      if (LENGTH_POLICY.validate(raw) instanceof PasswordPolicyResult.Violation violation) {
        return Result.failure(new PasswordRejection(violation.reason()));
      }
    } finally {
      Arrays.fill(raw, '\0');
    }
    return Result.success(password);
  }

  private static String humanise(PasswordInputViolation violation) {
    return violation.name().toLowerCase(Locale.ROOT).replace('_', ' ');
  }
}
