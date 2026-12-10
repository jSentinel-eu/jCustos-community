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
package eu.jsentinel.jcustos.demo.restclient.security;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.LoginSucceeded;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.autoservice.api.JCustosAutoService;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.demo.restclient.backend.BackendClientProvider;
import eu.jsentinel.jcustos.demo.restclient.backend.Credentials;
import eu.jsentinel.jcustos.demo.restclient.backend.LoginResult;
import eu.jsentinel.jcustos.demo.restclient.backend.RemoteUser;
import eu.jsentinel.jcustos.net.vaadin.VaadinClientAddress;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

/**
 * SPI-loaded {@link AuthenticationService} that delegates the credential
 * check to the demo-rest backend via {@link BackendClientProvider}.
 * <p>
 * On a successful login the returned token + {@link RemoteUser} are
 * stored in {@link ClientJCustosContext} so subsequent calls
 * ({@code loadSubject}, {@code SubjectStore.currentSubject(...)}) return
 * them without another round-trip. The user is a cache: from then on
 * {@link BackendSnapshotRevalidator} confirms it with the backend before
 * navigations and before in-view actions the UI decides itself (SB76).
 * <p>
 * Repeated failures are throttled locally, but not from here: since 00.84.00
 * the library {@code LoginView} runs the complete {@code LoginAttemptPolicy}
 * protocol around {@link #checkCredentials(Credentials)} (JS-SEC-124). A
 * locked-out attempt never reaches this service, so a brute-force attempt
 * still stops at the Vaadin layer before issuing yet another HTTP call
 * against the backend; a second policy call from here would reserve and count
 * every attempt twice.
 * <p>
 * SB34: the backend call carries the browser's address ({@link
 * eu.jsentinel.jcustos.demo.restclient.backend.DemoBackendClient#login(Credentials, String)}),
 * resolved through the registered {@code ClientAddressResolver} before the call. The backend
 * counts per browser only when it trusts this server's {@code X-Forwarded-For}
 * ({@code -Djcustos.demo.rest.trusted-proxies}); without that, every user still shares the
 * backend's per-address counter. The Vaadin tier's own address counter
 * ({@link DemoPolicyInitListener#newLoginAttemptPolicy()}) only slows a single browser down -
 * it does not keep it below the backend's block threshold.
 * <p>
 * SB75 (CWE-703, CWE-645): only a verdict about the credentials returns {@code false}. When
 * the backend gives none - it throttles or locks the sign-in (HTTP 429), sheds the check
 * (HTTP 503), fails, answers without a token or cannot be reached - this service throws
 * {@link CredentialVerificationUnavailableException}. The library {@code LoginView} then
 * gives the reserved attempt back, counts nothing and writes no {@code LoginFailed}, and the
 * user is told that sign-in is temporarily unavailable. A throttle or lockout of the backend
 * is therefore reported as "temporarily unavailable" and never counted a second time here;
 * before 00.85.00 every such answer counted as a wrong password, so a backend outage locked
 * users out locally for longer than it lasted.
 */
@JCustosAutoService(AuthenticationService.class)
public class RestBackedAuthenticationService
    implements AuthenticationService<Credentials, RemoteUser>, HasLogger {

  /**
   * {@inheritDoc}
   *
   * @return {@code true} when the backend accepted the credentials, {@code false} only when it
   *         rejected them (HTTP 401 or 400)
   * @throws CredentialVerificationUnavailableException when the backend gave no verdict
   *         ({@link LoginResult.Unavailable}, SB75)
   */
  @Override
  public boolean checkCredentials(Credentials credentials) {
    if (credentials == null) {
      return false;
    }

    // SB34 (CWE-645, CWE-307): resolve the browser's address before the backend call and
    // hand it on, so the backend throttles and audits per browser instead of counting every
    // user against the Vaadin server's own address.
    String clientAddress = currentClientAddress();
    LoginResult result = BackendClientProvider.client().login(credentials, clientAddress);
    // SB75: a switch over the sealed result, so a future outcome cannot end as a silent false
    return switch (result) {
      case LoginResult.Authenticated(String token, RemoteUser user) -> {
        ClientJCustosContext.setActiveLogin(token, user);
        auditLoginSucceeded(user, clientAddress);
        yield true;
      }
      case LoginResult.InvalidCredentials ignored -> false;
      case LoginResult.Unavailable(Duration retryAfter, String reason) -> {
        // No verdict about the password: exactly this exception, never another one - LoginView
        // counts every other exception as a failed attempt (XR09-6). Never the credentials.
        logger().warn("Backend gave no verdict on the sign-in ({}, retry after {}); "
            + "not counted as a failed attempt", reason, retryAfter);
        throw new CredentialVerificationUnavailableException();
      }
    };
  }

  private static void auditLoginSucceeded(RemoteUser user, String clientAddress) {
    JCustosAuditService sink = JCustosServiceResolver.securityAuditService();
    try {
      sink.publish(new LoginSucceeded(
          Instant.now(Clock.systemUTC()), user.subjectId(), clientAddress, null));
    } catch (RuntimeException ignored) {
      // never block a successful login because the audit sink failed
    }
  }

  @Override
  public RemoteUser loadSubject(Credentials credentials) {
    return ClientJCustosContext.user().orElse(null);
  }

  @Override
  public Class<RemoteUser> subjectType() {
    return RemoteUser.class;
  }

  /** JS-SEC-061: resolved through the registered ClientAddressResolver, never getRemoteAddr() directly. */
  private static String currentClientAddress() {
    return VaadinClientAddress.current().orElse(null);
  }
}
