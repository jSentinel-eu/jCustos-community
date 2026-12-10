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
package eu.jsentinel.jcustos.demo.restclient.backend;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Duration;

/**
 * Outcome of {@link DemoBackendClient#login(Credentials)}. All three branches
 * are legitimate, so a sealed result fits better than an exception.
 * <p>
 * SB75 (CWE-703, CWE-645): only {@link InvalidCredentials} is a verdict against the
 * password. {@link Unavailable} means the backend gave <em>no</em> verdict - it throttled
 * or locked the sign-in (HTTP 429), shed the check (HTTP 503), failed, answered without a
 * token or could not be reached at all. A caller must never count it as a failed attempt;
 * {@code RestBackedAuthenticationService} turns it into
 * {@code CredentialVerificationUnavailableException}, the one exception {@code LoginView}
 * treats as "could not verify".
 * <p>
 * Migration (00.85.00): {@code TransportError} is gone; every case it covered is now
 * {@link Unavailable}. A {@code switch} over this type has to handle the new case.
 */
public sealed interface LoginResult
    permits LoginResult.Authenticated,
            LoginResult.InvalidCredentials,
            LoginResult.Unavailable {

  /** The backend accepted the credentials and issued {@code token}. */
  record Authenticated(String token, RemoteUser user) implements LoginResult {
  }

  /** The backend rejected the credentials (HTTP 401) or the input (HTTP 400): a verdict. */
  record InvalidCredentials() implements LoginResult {
  }

  /**
   * The backend gave no verdict about the credentials (SB75).
   *
   * @param retryAfter how long the backend asked the caller to wait (its {@code Retry-After},
   *                   capped at {@link HttpDemoBackendClient#MAX_RETRY_AFTER}), or
   *                   {@code null} when it named no usable wait
   * @param reason     a short diagnostic code such as {@code backend_status_429} or
   *                   {@code missing_token}; never contains what was entered
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  record Unavailable(Duration retryAfter, String reason) implements LoginResult {
  }
}
