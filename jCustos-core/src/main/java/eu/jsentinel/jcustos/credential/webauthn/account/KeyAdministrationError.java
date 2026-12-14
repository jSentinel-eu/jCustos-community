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
package eu.jsentinel.jcustos.credential.webauthn.account;

import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Objects;

/**
 * Why {@link SecurityKeyAdministration} refused a change (00.86.00, S6; Architecture-WebAuthn
 * 4.5, 5.6, 5.8). A refusal changes nothing - with the one exception that {@link Unavailable}
 * describes for a reset that failed half-way. Every variant has a stable {@link #code()}.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public sealed interface KeyAdministrationError
    permits KeyAdministrationError.SelfActionRefused, KeyAdministrationError.FreshProofRequired,
            KeyAdministrationError.KeyNotFound, KeyAdministrationError.LastRequiredKey,
            KeyAdministrationError.LastPasswordlessKey, KeyAdministrationError.UnknownAccount,
            KeyAdministrationError.Unavailable {

  /** Code of {@link SelfActionRefused}. */
  String SELF_ACTION_REFUSED = "webauthn/admin-self-action-refused";
  /** Code of {@link FreshProofRequired}. */
  String FRESH_PROOF_REQUIRED = "webauthn/admin-fresh-proof-required";
  /** Code of {@link KeyNotFound}. */
  String KEY_NOT_FOUND = "webauthn/admin-key-not-found";
  /** Code of {@link LastRequiredKey}. */
  String LAST_REQUIRED_KEY = "webauthn/admin-last-required-key";
  /** Code of {@link LastPasswordlessKey}. */
  String LAST_PASSWORDLESS_KEY = "webauthn/admin-last-passwordless-key";
  /** Code of {@link UnknownAccount}. */
  String UNKNOWN_ACCOUNT = "webauthn/admin-unknown-account";
  /** Code of {@link Unavailable}. */
  String UNAVAILABLE = "webauthn/admin-unavailable";

  /** @return the stable, machine-readable code */
  String code();

  /**
   * An administrator may not change the own security keys through the administration
   * (four-eyes rule, Architecture 4.5): another administrator does it, and the last
   * administrator uses the emergency access (Architecture 8).
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record SelfActionRefused() implements KeyAdministrationError {
    @Override
    public String code() {
      return SELF_ACTION_REFUSED;
    }
  }

  /**
   * The administrator's session holds no fresh proof that the requirement accepts.
   *
   * @param requirement the step-up the administrator completes first; non-null
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record FreshProofRequired(StepUpRequirement requirement) implements KeyAdministrationError {

    /** Validates the component. */
    public FreshProofRequired {
      Objects.requireNonNull(requirement, "requirement must not be null");
    }

    @Override
    public String code() {
      return FRESH_PROOF_REQUIRED;
    }
  }

  /**
   * The account holds no such key at the RP ID.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record KeyNotFound() implements KeyAdministrationError {
    @Override
    public String code() {
      return KEY_NOT_FOUND;
    }
  }

  /**
   * The key is the last one that meets the account's requirement (Architecture 5.6): it is
   * removed only together with all others, by {@link SecurityKeyAdministration#resetKeys}, which
   * issues an enrolment link at the same time.
   *
   * @param compliantActive the active keys of the account that meet the rule, the key included
   * @param minimum         the number of keys the rule demands
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record LastRequiredKey(int compliantActive, int minimum) implements KeyAdministrationError {

    /** Validates the components. */
    public LastRequiredKey {
      if (compliantActive < 0 || minimum < 1) {
        throw new IllegalArgumentException("compliantActive must be >= 0 and minimum >= 1");
      }
    }

    @Override
    public String code() {
      return LAST_REQUIRED_KEY;
    }
  }

  /**
   * The key is the last active key of an account whose password sign-in is switched off: it is
   * removed only by {@link SecurityKeyAdministration#resetKeys}, which leaves the account the
   * enrolment link as its way back.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record LastPasswordlessKey() implements KeyAdministrationError {
    @Override
    public String code() {
      return LAST_PASSWORDLESS_KEY;
    }
  }

  /**
   * The account is not known to the application's {@link AccountExistence} check, so no
   * enrolment link is issued for it - a mistyped or not yet created subject id would otherwise
   * receive keys before the account exists.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record UnknownAccount() implements KeyAdministrationError {
    @Override
    public String code() {
      return UNKNOWN_ACCOUNT;
    }
  }

  /**
   * A store, the step-up check or the rule of the account is not available - or, for a reset,
   * the account's sessions cannot be revoked: no change listener is configured or the account
   * has no user name (refused before anything changes), or the listener threw (RF01 of
   * 00.86.00).
   *
   * <p>Nothing changed, with one exception: a reset that fails after its link was issued
   * withdraws the link again, but recovery codes it had already retired stay retired, keys it
   * had already removed stay removed (a key store that failed half-way may have removed some),
   * and sessions, tokens and step-up assurances it had already revoked stay revoked. All leave
   * the account no weaker than before; repeating the reset completes it.</p>
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record Unavailable() implements KeyAdministrationError {
    @Override
    public String code() {
      return UNAVAILABLE;
    }
  }
}
