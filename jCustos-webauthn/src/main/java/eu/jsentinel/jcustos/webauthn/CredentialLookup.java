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
package eu.jsentinel.jcustos.webauthn;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;

import java.util.Optional;

/**
 * Finds a registered key by its credential ID at the end of an assertion. Implemented by the
 * caller over whatever holds the keys; the store SPI of jCustos-core takes this role later.
 *
 * <p>Absence is a normal answer (an unknown key), not a failure. A store that cannot answer
 * must throw rather than report absence; the ceremony then fails closed with
 * {@link CeremonyError.Unavailable}.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface CredentialLookup {

  /**
   * The key registered under {@code credentialId} for the configured RP ID.
   *
   * @param credentialId the ID from the assertion
   * @return the key, or empty when none is registered
   */
  Optional<SecurityKeyCredential> find(CredentialId credentialId);
}
