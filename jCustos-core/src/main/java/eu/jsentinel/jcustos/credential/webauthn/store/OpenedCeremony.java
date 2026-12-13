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
import eu.jsentinel.jcustos.credential.webauthn.CeremonyId;

import java.util.Objects;

/**
 * A ceremony {@link WebAuthnCeremonyStore#open} has stored: the handle the browser receives
 * with the options, and the stored record with the challenge the options carry. The store keeps
 * only the hash of the handle.
 *
 * @param id     the handle for the browser; non-null
 * @param record the stored record; non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record OpenedCeremony(CeremonyId id, CeremonyRecord record) {

  /** Validates the components. */
  public OpenedCeremony {
    Objects.requireNonNull(id, "id must not be null");
    Objects.requireNonNull(record, "record must not be null");
  }

  @Override
  public String toString() {
    return "OpenedCeremony[id=<redacted>, record=" + record + "]";
  }
}
