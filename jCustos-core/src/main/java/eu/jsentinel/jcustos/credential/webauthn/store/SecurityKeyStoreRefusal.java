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
package eu.jsentinel.jcustos.credential.webauthn.store;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Objects;

/**
 * Why a {@link WebAuthnCredentialStore} or a {@link SecurityKeyAccountStateStore} refused a
 * write (00.86.00, S2b). A refusal changes nothing. Every variant has a stable diagnostic code
 * in the {@code webauthn/} namespace; none carries a key, a user handle or another secret.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public sealed interface SecurityKeyStoreRefusal
    permits SecurityKeyStoreRefusal.Duplicate, SecurityKeyStoreRefusal.CapacityExceeded,
            SecurityKeyStoreRefusal.Stale, SecurityKeyStoreRefusal.NotFound,
            SecurityKeyStoreRefusal.BelowMinimum {

  /** @return the stable diagnostic code */
  String code();

  /**
   * The identity is taken: a credential id already registered at the RP ID, or a user handle
   * already given to another account at the RP ID - in any tenant.
   */
  record Duplicate() implements SecurityKeyStoreRefusal {
    @Override
    public String code() {
      return "webauthn/store-duplicate";
    }
  }

  /**
   * The store is full, or the account holds as many keys as the store allows (CWE-770). Nothing
   * is displaced to make room.
   *
   * @param code  the stable code, ending in {@code -capacity-exceeded}
   * @param scope which bound was reached
   */
  record CapacityExceeded(String code, Scope scope) implements SecurityKeyStoreRefusal {

    /** Which bound refused the write. */
    public enum Scope {
      /** The store as a whole is full. */
      STORE,
      /** The account holds the maximum number of keys. */
      ACCOUNT
    }

    /** Validates the components. */
    public CapacityExceeded {
      Objects.requireNonNull(code, "code must not be null");
      if (code.isBlank()) {
        throw new IllegalArgumentException("code must not be blank");
      }
      Objects.requireNonNull(scope, "scope must not be null");
    }
  }

  /**
   * Compare-and-set lost: the stored version is not the expected one. The caller reads again
   * and decides anew; it never overwrites blindly.
   */
  record Stale() implements SecurityKeyStoreRefusal {
    @Override
    public String code() {
      return "webauthn/store-stale";
    }
  }

  /** Nothing is stored under the given identity. */
  record NotFound() implements SecurityKeyStoreRefusal {
    @Override
    public String code() {
      return "webauthn/store-not-found";
    }
  }

  /**
   * Removing the key would leave the account with fewer active keys than the caller required
   * (Architecture 4.5: the last key of a requirement is not removed).
   *
   * @param active     the account's active keys before the removal
   * @param keepActive the number of active keys the caller required to remain
   */
  record BelowMinimum(int active, int keepActive) implements SecurityKeyStoreRefusal {
    /** Validates the components. */
    public BelowMinimum {
      if (active < 0 || keepActive < 1) {
        throw new IllegalArgumentException("active must be >= 0 and keepActive >= 1");
      }
    }

    @Override
    public String code() {
      return "webauthn/store-below-minimum";
    }
  }
}
