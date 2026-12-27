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
package eu.jsentinel.jcustos.oidc.api;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.io.Serial;

/**
 * Thrown by a {@link LogoutInitiator} that refuses the {@code post_logout_redirect_uri} of a
 * {@link LogoutRequest} because its {@link PostLogoutRedirectValidator} does not allow it
 * (JS-SEC-089, CWE-601).
 *
 * <p>A subclass of {@link IllegalArgumentException}, so a {@code catch} written for the refusal
 * before 00.87.00 still catches it. The type lets an adapter tell the refusal apart from any
 * other failure of the logout computation without reading the message (SL208, CWE-117,
 * CWE-532): {@code AbstractOidcLogoutView} logs the reason code {@code oidc/logout-redirect-refused}
 * for it and never the message, which names the refused target.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public class PostLogoutRedirectRefusedException extends IllegalArgumentException {

  @Serial
  private static final long serialVersionUID = 1L;

  /**
   * @param message the description of the refusal; it must not carry the target unfiltered,
   *                because the message can reach a log
   */
  public PostLogoutRedirectRefusedException(String message) {
    super(message);
  }
}
