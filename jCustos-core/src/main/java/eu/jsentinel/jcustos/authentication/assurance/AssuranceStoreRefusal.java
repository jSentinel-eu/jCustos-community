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
package eu.jsentinel.jcustos.authentication.assurance;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Objects;

/**
 * Why an {@link AuthenticationAssuranceStore} refused a write (00.86.00, S2b). A refusal changes
 * nothing; every variant has a stable code in the {@code assurance/} namespace.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public sealed interface AssuranceStoreRefusal
    permits AssuranceStoreRefusal.SubjectMismatch, AssuranceStoreRefusal.CapacityExceeded,
            AssuranceStoreRefusal.NotFound, AssuranceStoreRefusal.TargetOccupied {

  /** @return the stable diagnostic code */
  String code();

  /**
   * The session's assurance belongs to another tenant or subject, or the proof is a federated
   * login of another issuer than the session's. A proof is never added to the session of
   * someone else (CWE-384); the caller ends the session.
   */
  record SubjectMismatch() implements AssuranceStoreRefusal {
    @Override
    public String code() {
      return "assurance/subject-mismatch";
    }
  }

  /**
   * The store is full of sessions; nothing is displaced (CWE-770). The sign-in fails closed.
   *
   * @param code the stable code, ending in {@code -capacity-exceeded}
   */
  record CapacityExceeded(String code) implements AssuranceStoreRefusal {
    /** Validates the component. */
    public CapacityExceeded {
      Objects.requireNonNull(code, "code must not be null");
      if (code.isBlank()) {
        throw new IllegalArgumentException("code must not be blank");
      }
    }
  }

  /** No assurance is stored for the session. */
  record NotFound() implements AssuranceStoreRefusal {
    @Override
    public String code() {
      return "assurance/not-found";
    }
  }

  /**
   * The target id of a rekey already holds an assurance; merging two sessions' proofs is
   * refused (CWE-384).
   */
  record TargetOccupied() implements AssuranceStoreRefusal {
    @Override
    public String code() {
      return "assurance/target-occupied";
    }
  }
}
