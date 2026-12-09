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

import eu.jsentinel.jcustos.bootstrap.BootstrapStatus;

import java.util.List;

/**
 * Encapsulated, domain-shaped contract for talking to the {@code demo-rest}
 * backend. The Vaadin UI sees only this interface — no
 * {@code java.net.http}, no JSON, no HTTP status codes, no endpoint paths.
 * <p>
 * Outcomes are split between sealed result types (login, bootstrap setup —
 * legitimate multi-pathway outcomes) and {@link BackendException} (read /
 * mutate operations — failure is exceptional and pattern-matched on the
 * semantic {@code Kind}).
 */
public interface DemoBackendClient {

  // ── Bootstrap ────────────────────────────────────────────────

  BootstrapStatus bootstrapStatus();

  BootstrapResult createInitialAdmin(BootstrapAdminRequest request);

  /**
   * Creates the initial administrator on behalf of the browser at {@code clientAddress}
   * (SB34), so the backend's bootstrap throttle and audit see that browser rather than the
   * Vaadin server. See {@link #login(Credentials, String)} for how the address travels.
   * <p>
   * The default ignores the address and delegates to
   * {@link #createInitialAdmin(BootstrapAdminRequest)}, so existing implementations keep
   * compiling.
   *
   * @param request       the bootstrap form
   * @param clientAddress the browser's address as resolved by the Vaadin tier, or
   *                      {@code null} when unknown
   * @return the outcome
   * @since 00.84.30
   */
  default BootstrapResult createInitialAdmin(BootstrapAdminRequest request,
                                             String clientAddress) {
    return createInitialAdmin(request);
  }

  // ── Authentication ───────────────────────────────────────────

  LoginResult login(Credentials credentials);

  /**
   * Signs in on behalf of the browser at {@code clientAddress} (SB34, CWE-645, CWE-307).
   * <p>
   * The Vaadin tier calls the backend for every browser, so without this the backend sees
   * every sign-in coming from the Vaadin server's own address: its per-address rate limit
   * and abuse detection count all users together, and 120 sign-ins in an hour - failed or
   * successful - lock everybody out for 30 minutes. {@link HttpDemoBackendClient} sends the
   * address as the single value of {@code X-Forwarded-For}; the backend honours it only from
   * a peer it trusts ({@code -Djcustos.demo.rest.trusted-proxies}).
   * <p>
   * The default ignores the address and delegates to {@link #login(Credentials)}, so existing
   * implementations keep compiling.
   *
   * @param credentials   what the user entered
   * @param clientAddress the browser's address as resolved by the Vaadin tier, or
   *                      {@code null} when unknown; anything but an IP literal is not sent
   * @return the outcome
   * @since 00.84.30
   */
  default LoginResult login(Credentials credentials, String clientAddress) {
    return login(credentials);
  }

  /** @throws BackendException with {@link BackendException.Kind#Unauthenticated} if the token is invalid */
  RemoteUser currentUser(String token);

  void logout(String token);

  // ── Operations ───────────────────────────────────────────────

  /** Operations the authenticated subject is allowed to invoke. */
  List<RemoteOperation> visibleOperations(String token);

  // ── Documents ────────────────────────────────────────────────

  List<RemoteDocument> listDocuments(String token);

  RemoteDocument createDocument(String token, String title);

  void deleteDocument(String token, long id);

  // ── Admin ────────────────────────────────────────────────────

  RemoteAdminStatus adminStatus(String token);

  /**
   * Returns every user known to the backend. Requires {@code admin:roles}.
   *
   * @throws BackendException with {@link BackendException.Kind#Forbidden}
   *         if the subject lacks the permission
   */
  List<RemoteUserEntry> listUsers(String token);

  /**
   * Replaces the role of {@code username}. Returns the updated entry as
   * seen by the backend.
   *
   * @throws BackendException with {@link BackendException.Kind#Forbidden}
   *         if the subject lacks {@code admin:roles}, {@link
   *         BackendException.Kind#NotFound} if the user is unknown, or
   *         {@link BackendException.Kind#BadRequest} for an unknown role
   */
  RemoteUserEntry setUserRole(String token, String username, String role);

  /**
   * Creates a new user.
   *
   * @throws BackendException with {@link BackendException.Kind#Conflict}
   *         if the username already exists, {@link
   *         BackendException.Kind#BadRequest} for malformed input
   */
  RemoteUserEntry createUser(
      String token, String username, String password, String displayName, String role);

  /**
   * Removes the user identified by {@code username}.
   *
   * @throws BackendException with {@link BackendException.Kind#NotFound}
   *         if the user is unknown
   */
  void deleteUser(String token, String username);
}
