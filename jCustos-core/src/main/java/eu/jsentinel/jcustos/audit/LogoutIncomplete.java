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
package eu.jsentinel.jcustos.audit;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.logout.LogoutListener;
import eu.jsentinel.jcustos.logout.LogoutScope;

import java.time.Instant;
import java.util.Objects;

/**
 * A logout reached a session, but at least one {@link LogoutListener} failed for it, so the
 * application-side teardown of that session may be incomplete (SL057, CWE-778, CWE-390).
 *
 * <p>Emitted by {@code SubjectClearingLogoutService} instead of {@link LogoutPerformed}. Until
 * 00.87.00 such a session was audited as {@link LogoutPerformed}, as if every listener had
 * ended it, and the registry had already forgotten it, so a second logout could not reach it.
 * The session registry itself has been cleared all the same - with a store-backed registry
 * the framework session is revoked on every node; what a listener did not do, such as revoking
 * a token the application issued itself, is still outstanding. A later logout of all sessions
 * of the subject through the same service notifies the listeners for the session again.</p>
 *
 * @param timestamp       UTC creation time, never {@code null}
 * @param subjectId       subject identifier, never {@code null}
 * @param sessionId       the {@link SessionRef} of the session the listeners failed for, or
 *                        {@code null} when the logout carried no session id
 *                        ({@link LogoutScope#CurrentSession} without a known session id). Never
 *                        the identifier itself (JS-SEC-117, CWE-532); the
 *                        constructor reduces a raw value itself (SL009)
 * @param scope           scope of the logout, never {@code null}
 * @param failedListeners number of listeners that threw for this session; positive
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public record LogoutIncomplete(
    Instant timestamp,
    String subjectId,
    String sessionId,
    LogoutScope scope,
    int failedListeners
) implements AuditEvent {

  /** Validates the record components. */
  public LogoutIncomplete {
    Objects.requireNonNull(timestamp, "timestamp");
    Objects.requireNonNull(subjectId, "subjectId");
    Objects.requireNonNull(scope, "scope");
    if (failedListeners < 1) {
      throw new IllegalArgumentException("failedListeners must be positive");
    }
    // SL009 (JS-SEC-117): the reference only, whoever produced the event; idempotent
    sessionId = SessionRef.ofNullable(sessionId);
  }
}
