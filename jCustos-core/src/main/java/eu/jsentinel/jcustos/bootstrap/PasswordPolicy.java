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

import java.util.Objects;
import java.util.OptionalInt;

/**
 * Validates a candidate password against the minimum acceptance rules.
 * Applications can plug stronger policies in.
 */
public interface PasswordPolicy {

  PasswordPolicyResult validate(char[] password);

  /**
   * Hint for UI surfaces. Returns the lower bound this policy enforces in
   * characters, or {@link OptionalInt#empty()} when the policy is not
   * length-based.
   * <p>
   * A character is a Unicode code point, as NIST SP 800-63B-4
   * &sect;3.1.1.2 requires and {@link MinimumLengthPasswordPolicy} counts.
   * Client-side checks that count UTF-16 code units - the HTML
   * {@code minlength} attribute, {@code String.length()} in JavaScript, a
   * Vaadin {@code PasswordField.setMinLength} - count a character outside
   * the Basic Multilingual Plane twice and may therefore accept a password
   * the server-side policy rejects. They are a convenience only; the server
   * decision stands.
   * <p>
   * The framework does not call this method during validation — it is
   * purely informational for consumer-side UI hints (helper text on a
   * password field, optional client-side pre-checks). A single source of
   * truth so the UI hint and the server-side policy cannot drift.
   *
   * @return optional minimum length, empty when this policy does not
   *         enforce a length floor.
   * @since 00.74.10
   */
  default OptionalInt minLength() {
    return OptionalInt.empty();
  }

  /**
   * Outcome of {@link #validate(char[])}: either {@link Ok} or a {@link Violation} that carries
   * the reason the password was refused.
   * <p>
   * Until 00.86.00 this was a record of a {@code boolean} and a nullable reason, so
   * {@code ok().reason()} answered {@code null} and every caller had to guard against it. Since
   * 00.87.00 the reason exists only on {@link Violation}, where it is never {@code null} or
   * blank; callers switch over the two cases instead:
   * <pre>{@code
   * switch (policy.validate(password)) {
   *   case PasswordPolicyResult.Ok ok -> proceed();
   *   case PasswordPolicyResult.Violation violation -> refuse(violation.reason());
   * }
   * }</pre>
   * The factories {@link #ok()} and {@link #violation(String)} and the predicate
   * {@link #valid()} remain, so producers and callers that only branch on the outcome keep
   * compiling.
   */
  sealed interface PasswordPolicyResult
      permits PasswordPolicyResult.Ok, PasswordPolicyResult.Violation {

    /**
     * The password satisfies the policy.
     *
     * @return the accepting outcome
     */
    static PasswordPolicyResult ok() {
      return new Ok();
    }

    /**
     * The password does not satisfy the policy.
     *
     * @param reason why the password was refused; non-{@code null}, non-blank
     * @return the refusing outcome
     * @throws NullPointerException     if {@code reason} is {@code null}
     * @throws IllegalArgumentException if {@code reason} is blank
     */
    static PasswordPolicyResult violation(String reason) {
      return new Violation(reason);
    }

    /**
     * Whether the password satisfies the policy.
     *
     * @return {@code true} for {@link Ok}, {@code false} for {@link Violation}
     */
    default boolean valid() {
      return this instanceof Ok;
    }

    /**
     * The password satisfies the policy. It carries no reason.
     *
     * @since 00.87.00
     */
    @ExperimentalJCustosApi
    record Ok() implements PasswordPolicyResult {
    }

    /**
     * The password does not satisfy the policy.
     *
     * @param reason why the password was refused; never {@code null} or blank, and suitable for
     *               the person who chose the password (it must not echo the password)
     * @since 00.87.00
     */
    @ExperimentalJCustosApi
    record Violation(String reason) implements PasswordPolicyResult {

      /**
       * Validates the reason.
       *
       * @throws NullPointerException     if {@code reason} is {@code null}
       * @throws IllegalArgumentException if {@code reason} is blank
       */
      public Violation {
        Objects.requireNonNull(reason, "reason");
        if (reason.isBlank()) {
          throw new IllegalArgumentException("reason must not be blank");
        }
      }
    }
  }
}
