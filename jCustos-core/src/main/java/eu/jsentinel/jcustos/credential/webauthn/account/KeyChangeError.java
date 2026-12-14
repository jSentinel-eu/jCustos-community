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
 * Why the {@link SecurityKeyAccountService} refused a change of the holder's own keys
 * (Architecture 4.5, 5.6 of 00.86.00). Every case carries a stable code after the pattern
 * {@code webauthn/…}; none carries a credential id, a label or another account's data.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public sealed interface KeyChangeError
    permits KeyChangeError.KeyNotFound, KeyChangeError.InvalidLabel,
            KeyChangeError.LastRequiredKey, KeyChangeError.LastPasswordlessKey,
            KeyChangeError.FreshProofRequired, KeyChangeError.Unavailable {

  /** @return the stable diagnostic code */
  String code();

  /**
   * The account holds no such key at the RP ID - also for a key of another account, which the
   * service never reveals (CWE-639).
   */
  record KeyNotFound() implements KeyChangeError {
    @Override
    public String code() {
      return "webauthn/key-not-found";
    }
  }

  /**
   * The label is blank, longer than
   * {@link eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord#MAX_LABEL_LENGTH}
   * characters after normalisation, or contains a control character.
   */
  record InvalidLabel() implements KeyChangeError {
    @Override
    public String code() {
      return "webauthn/invalid-label";
    }
  }

  /**
   * The key is the last one that meets the account's security-key requirement (Architecture
   * 5.6): the holder cannot remove it; an administrative reset can.
   *
   * @param compliantActive the active keys of the account that meet the rule, the key included
   * @param minimum         the number of keys the rule demands
   */
  record LastRequiredKey(int compliantActive, int minimum) implements KeyChangeError {
    /** Validates the components. */
    public LastRequiredKey {
      if (compliantActive < 0 || minimum < 1) {
        throw new IllegalArgumentException("compliantActive must be >= 0 and minimum >= 1");
      }
    }

    @Override
    public String code() {
      return "webauthn/last-required-key";
    }
  }

  /**
   * The key is the last active key of an account whose password sign-in is switched off
   * (Architecture 3.3): removing it would leave the account without any way in.
   */
  record LastPasswordlessKey() implements KeyChangeError {
    @Override
    public String code() {
      return "webauthn/last-passwordless-key";
    }
  }

  /**
   * The session holds no fresh proof that meets {@code requirement}; the adapter asks for one
   * (a step-up) and tries again.
   *
   * @param requirement the proof the change needs; non-null
   */
  record FreshProofRequired(StepUpRequirement requirement) implements KeyChangeError {
    /** Validates the component. */
    public FreshProofRequired {
      Objects.requireNonNull(requirement, "requirement must not be null");
    }

    @Override
    public String code() {
      return "webauthn/fresh-proof-required";
    }
  }

  /**
   * A store, the role source or the policy could not answer, or a compare-and-set did not
   * settle; nothing was changed (fail closed).
   */
  record Unavailable() implements KeyChangeError {
    @Override
    public String code() {
      return "webauthn/unavailable";
    }
  }
}
