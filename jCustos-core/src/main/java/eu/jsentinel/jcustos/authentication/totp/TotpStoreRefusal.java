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
package eu.jsentinel.jcustos.authentication.totp;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Objects;

/**
 * Why a {@link TotpCredentialStore} refused a write (00.86.00, T2). A refusal changes nothing.
 * Every variant has a stable diagnostic code in the {@code totp/} namespace; none carries a
 * secret.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public sealed interface TotpStoreRefusal
    permits TotpStoreRefusal.Duplicate, TotpStoreRefusal.Stale, TotpStoreRefusal.NotFound,
            TotpStoreRefusal.StepNotAdvanced, TotpStoreRefusal.CapacityExceeded {

  /** @return the stable diagnostic code */
  String code();

  /**
   * The enrolment is active already. Activating it a second time would set its last accepted
   * step and its version back - a replayed confirmation would reopen used codes - so it is
   * refused.
   */
  record Duplicate() implements TotpStoreRefusal {
    @Override
    public String code() {
      return "totp/store-duplicate";
    }
  }

  /**
   * Compare-and-set lost: the stored record has another version, or belongs to another
   * enrolment of the account; or, for {@link TotpCredentialStore#activateIfNotRemovedSince}, a
   * removal ran since the caller read the removal epoch. The caller reads again and decides anew;
   * a code checked against the outdated record is not accepted.
   */
  record Stale() implements TotpStoreRefusal {
    @Override
    public String code() {
      return "totp/store-stale";
    }
  }

  /** The account has no active TOTP credential. */
  record NotFound() implements TotpStoreRefusal {
    @Override
    public String code() {
      return "totp/store-not-found";
    }
  }

  /**
   * The step to store is not greater than the stored last accepted step (replay signal).
   */
  record StepNotAdvanced() implements TotpStoreRefusal {
    @Override
    public String code() {
      return "totp/store-step-not-advanced";
    }
  }

  /**
   * The store holds as many accounts as it may (CWE-770). Nothing is displaced; an account
   * that has a credential can still replace it.
   *
   * @param code the stable code, ending in {@code -capacity-exceeded}
   */
  record CapacityExceeded(String code) implements TotpStoreRefusal {

    /**
     * Validates the code.
     *
     * @param code the code
     */
    public CapacityExceeded {
      Objects.requireNonNull(code, "code");
      if (code.isBlank()) {
        throw new IllegalArgumentException("code must not be blank");
      }
    }
  }
}
