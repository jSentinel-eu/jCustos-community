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
package eu.jsentinel.jcustos.bootstrap;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Locale;
import java.util.regex.Pattern;

/**
 * The user-name rule of the initial-administrator bootstrap, shared with every other way an
 * application creates an account (SL097, CWE-20, CWE-1289): 1 to {@value #MAX_LENGTH}
 * characters from {@code [A-Za-z0-9._-]}. No white space, no control character and none of
 * the characters that carry a meaning in a URI ({@code ?}, {@code #}, {@code %}, {@code /}) -
 * so a name is safe as a path segment, a log value and an audit subject (SL112).
 *
 * <p>Two names that differ only in case are the same account for a reader of the audit trail;
 * {@link #canonical(String)} gives the form a store compares for uniqueness.
 *
 * <p>Until 00.86.00 the rule lived privately in {@link InitialAdminBootstrapService}, so the
 * first administrator was checked and every further account was not.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class UsernameRule {

  /** Longest user name the rule accepts: {@value}. */
  public static final int MAX_LENGTH = 64;

  /** The rule as a regular expression: {@value}. */
  public static final String REGEX = "[A-Za-z0-9._-]{1," + MAX_LENGTH + "}";

  /** Reason given for a name outside the rule: {@value}. */
  public static final String VIOLATION_MESSAGE =
      "username must be 1-" + MAX_LENGTH + " chars of [A-Za-z0-9._-]";

  private static final Pattern PATTERN = Pattern.compile(REGEX);

  private UsernameRule() {
  }

  /**
   * @param username the candidate name; may be {@code null}
   * @return whether {@code username} is 1 to {@value #MAX_LENGTH} characters from
   *         {@code [A-Za-z0-9._-]}
   */
  public static boolean isValid(String username) {
    return username != null && PATTERN.matcher(username).matches();
  }

  /**
   * The form under which two user names are the same account: lower case in
   * {@link Locale#ROOT}. Apply it to a name that passed {@link #isValid(String)}; the rule
   * admits ASCII only, so the result is unambiguous.
   *
   * @param username the name; non-null
   * @return {@code username} in lower case
   */
  public static String canonical(String username) {
    return username.toLowerCase(Locale.ROOT);
  }
}
