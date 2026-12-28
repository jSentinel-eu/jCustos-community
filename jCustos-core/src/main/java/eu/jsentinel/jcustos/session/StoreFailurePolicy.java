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
package eu.jsentinel.jcustos.session;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * What a per-request revocation check does when its {@link SessionStore} cannot be read
 * (SC084, CWE-636, CWE-613): {@link SessionStore#findById(SessionId)} threw, so whether the
 * session was revoked is not known.
 *
 * <p>Both adapters take it: {@code RestSessionRevocation.onStoreFailure(...)} on the REST
 * request path and {@code VaadinSessionRevocation.onStoreFailure(...)} on every checked
 * Vaadin request. {@link #PROCEED} keeps a store outage from logging every user out, at the
 * price that a revoked session is served until the store answers again; {@link #REFUSE}
 * keeps a revocation reliable, at the price that every checked request of a recorded or
 * unrecorded session is refused while the store is down.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public enum StoreFailurePolicy {

  /**
   * The revocation check is skipped and the request goes on to the remaining checks. A
   * revoked session is not recognised until the store answers again (JS-SEC-131).
   */
  PROCEED,

  /**
   * The request is refused as unauthenticated - on REST answered with {@code 401}, on Vaadin
   * by ending the session - and audited as {@code SessionInvalidated} with the reason
   * {@code StoreUnavailable}. The session is not taken to be revoked: once the store answers
   * again, a session whose record is intact works as before (on REST; Vaadin has ended it).
   */
  REFUSE
}
