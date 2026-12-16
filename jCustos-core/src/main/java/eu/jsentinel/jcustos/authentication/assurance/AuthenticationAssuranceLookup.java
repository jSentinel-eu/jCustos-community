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
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;

import java.util.Optional;

/**
 * Finds the {@link AuthenticationAssurance} of the session an access decision is made for - the
 * hook through which {@code PolicyContext.authenticationAssurance()} reaches the session
 * (Architecture 4.3 of 00.86.00, S5a). An adapter registers its implementation with
 * {@link AuthenticationAssuranceLookups#add}; the Vaadin adapter reads the assurance of the
 * current {@code VaadinSession}, the REST adapter that of the request being decided. Several
 * lookups may be registered at once (RF03): each answers empty outside the requests of its own
 * adapter, so the first non-empty answer is the one of the request's session.
 *
 * <p>An implementation answers only with the assurance of the session the request belongs to,
 * and only when it belongs to the subject bound to that session (CWE-384). Empty is the
 * fail-closed answer: no proof.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface AuthenticationAssuranceLookup {

  /**
   * The assurance of the session the request belongs to.
   *
   * @param context the access context of the request; non-null
   * @return the assurance, or empty when there is none or it cannot be established
   */
  Optional<AuthenticationAssurance> find(AccessContext context);
}
