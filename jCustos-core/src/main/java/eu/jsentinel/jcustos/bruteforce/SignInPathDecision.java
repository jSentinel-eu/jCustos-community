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
package eu.jsentinel.jcustos.bruteforce;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Duration;
import java.util.Objects;

/**
 * What {@link SignInPathPolicies#admit} and {@link SignInPathPolicies#confirmSuccess} decided
 * for one attempt on a {@link SignInPath} (WebAuthn-6, Architecture 5.9 of 00.86.00).
 *
 * <p>Only {@link Admitted} lets the attempt go on. Every other variant is a refusal: the caller
 * does not check the credential (after {@code admit}) or does not establish a session (after
 * {@code confirmSuccess}), and answers with the one generic error of its path - a refusal never
 * tells a client whether the counter or the account refused it. The variants carry a stable
 * {@link #code()} for logs and audit; they carry no user name and no secret.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public sealed interface SignInPathDecision
    permits SignInPathDecision.Admitted, SignInPathDecision.LockedOut,
            SignInPathDecision.AccountRefused, SignInPathDecision.AccountUndecidable {

  /** @return the stable machine-readable code (kebab-case) */
  String code();

  /** @return {@code true} for {@link Admitted} only */
  default boolean admitted() {
    return this instanceof Admitted;
  }

  /**
   * The attempt may go on. After {@link SignInPathPolicies#admit} it holds a reservation of the
   * path's counter, which the caller releases with exactly one report: {@code confirmSuccess},
   * {@code recordFailure} or {@code abandonAttempt}.
   */
  record Admitted() implements SignInPathDecision {

    /** The one instance. */
    public static final Admitted INSTANCE = new Admitted();

    @Override
    public String code() {
      return "sign-in-path/admitted";
    }
  }

  /**
   * The counter of the path is locked - by failures on this path only; failures on another path
   * never lock it.
   *
   * @param path      the locked path; non-null
   * @param remaining time until the lockout ends; non-null, not negative
   */
  record LockedOut(SignInPath path, Duration remaining) implements SignInPathDecision {

    /** Validates the components. */
    public LockedOut {
      Objects.requireNonNull(path, "path");
      Objects.requireNonNull(remaining, "remaining");
      if (remaining.isNegative()) {
        throw new IllegalArgumentException("remaining must be >= 0");
      }
    }

    @Override
    public String code() {
      return "sign-in-path/locked-out";
    }
  }

  /**
   * The {@link eu.jsentinel.jcustos.authentication.SubjectSignInGate SubjectSignInGate} refused
   * the account - unknown, or locked, disabled or compromised by an administrator. Applies to
   * every path but {@link SignInPath#PASSWORD}, whose credential check judges the account status
   * itself.
   *
   * @param path the path the attempt was made on; non-null
   */
  record AccountRefused(SignInPath path) implements SignInPathDecision {

    /** Validates the component. */
    public AccountRefused {
      Objects.requireNonNull(path, "path");
    }

    @Override
    public String code() {
      return "sign-in-path/account-refused";
    }
  }

  /**
   * The gate could not judge the account - its store failed (RF04). The attempt is refused all
   * the same (fail closed), but this is no statement about the account.
   *
   * @param path the path the attempt was made on; non-null
   */
  record AccountUndecidable(SignInPath path) implements SignInPathDecision {

    /** Validates the component. */
    public AccountUndecidable {
      Objects.requireNonNull(path, "path");
    }

    @Override
    public String code() {
      return "sign-in-path/account-undecidable";
    }
  }
}
