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
package eu.jsentinel.jcustos.webauthn.vaadin;

import com.svenruppert.functional.result.Result;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.WrappedSession;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnCeremonyService;
import eu.jsentinel.jcustos.net.vaadin.VaadinClientAddress;

import java.util.Objects;

/**
 * What the Vaadin components of this module need to run a ceremony (00.86.00, S4b): the
 * ceremony service, the tenant of a passwordless sign-in and the origin of the application.
 *
 * <p><strong>Origin.</strong> The origin is configured - the one of the
 * {@code WebAuthnConfiguration} the service was built with, for example
 * {@code https://login.example.org} - and never derived from request headers such as
 * {@code Host} or {@code X-Forwarded-*} (Architecture 6.1). The service checks that it names
 * one of its configured origins, binds the ceremony to it and, since 00.87.00 (SC052), accepts
 * only a browser response signed on exactly this origin. An application served under several
 * configured origins builds one instance per origin.</p>
 *
 * <p><strong>Binding.</strong> {@link #binding(String)} binds a ceremony to the HTTP session id,
 * the UI id and, for a second factor, the pending login (Architecture 6.10): a challenge issued
 * before the session id rotated is not accepted afterwards, and another tab cannot finish it.
 * The HTTP session id is the binding key and the UI id and the scope are the
 * {@linkplain CeremonyBinding#scope() scope}, so the audit events of a ceremony carry the
 * {@code SessionRef} of the HTTP session id - the reference the login, the session rotation,
 * the logout and the session assurance of the same session use (Architecture 6.9). Only the
 * digest of key and scope is stored.</p>
 *
 * @param service the ceremony service, normally {@code DefaultWebAuthnCeremonyService}; non-null
 * @param tenant  the tenant a passwordless sign-in takes place in; non-null
 * @param origin  the configured origin of the application; non-blank
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record SecurityKeyCeremonies(WebAuthnCeremonyService service, TenantId tenant,
                                    String origin) {

  /** Failure code of {@link #binding(String)}: no Vaadin session, HTTP session or UI is bound. */
  public static final String NO_SESSION = "webauthn/no-session";

  private static final String SEPARATOR = "|";

  /** Validates the components. */
  public SecurityKeyCeremonies {
    Objects.requireNonNull(service, "service must not be null");
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(origin, "origin must not be null");
    if (origin.isBlank()) {
      throw new IllegalArgumentException("origin must not be blank");
    }
  }

  /**
   * The ceremonies of the default tenant.
   *
   * @param service the ceremony service; non-null
   * @param origin  the configured origin; non-blank
   * @return the ceremonies
   */
  public static SecurityKeyCeremonies of(WebAuthnCeremonyService service, String origin) {
    return new SecurityKeyCeremonies(service, TenantId.DEFAULT, origin);
  }

  /**
   * The binding of a ceremony in the current Vaadin request: HTTP session id, UI id and
   * {@code scope} (the login id of a pending second factor, or a constant), with the client
   * address of the registered resolver for the throttle.
   *
   * @param scope what else the ceremony belongs to; non-blank
   * @return the binding, or {@value #NO_SESSION}
   */
  public Result<CeremonyBinding, String> binding(String scope) {
    Objects.requireNonNull(scope, "scope must not be null");
    VaadinSession session = VaadinSession.getCurrent();
    UI ui = UI.getCurrent();
    if (session == null || ui == null) {
      return Result.failure(NO_SESSION);
    }
    String sessionId;
    try {
      WrappedSession wrapped = session.getSession();
      sessionId = wrapped == null ? null : wrapped.getId();
    } catch (RuntimeException invalidated) {
      sessionId = null;
    }
    if (sessionId == null || sessionId.isBlank()) {
      return Result.failure(NO_SESSION);
    }
    String within = "vaadin" + SEPARATOR + ui.getUIId() + SEPARATOR + scope;
    return Result.success(new CeremonyBinding(sessionId, origin,
        VaadinClientAddress.current().filter(address -> !address.isBlank()), within));
  }
}
