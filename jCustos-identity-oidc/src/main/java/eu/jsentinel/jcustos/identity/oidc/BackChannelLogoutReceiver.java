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
package eu.jsentinel.jcustos.identity.oidc;

/*-
 * #%L
 * jCustos OIDC — Relying-Party identity layer
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.oauth2.FederatedLoginAudit;
import eu.jsentinel.jcustos.oidc.api.BackChannelLogoutOutcome;
import eu.jsentinel.jcustos.oidc.api.BackChannelLogoutToken;
import eu.jsentinel.jcustos.oidc.api.LogoutTokenValidationError;
import eu.jsentinel.jcustos.oidc.api.LogoutTokenValidator;
import eu.jsentinel.jcustos.oidc.api.SessionRegistry;

import java.util.Objects;
import java.util.Set;

/**
 * Receives an OIDC Back-Channel Logout request (V00.79): validates the posted
 * {@code logout_token} with a {@link LogoutTokenValidator}, then terminates the matching
 * RP sessions via the {@link SessionRegistry}. Pure token-in / outcome-out — it never
 * dereferences any URL from the token, so it introduces no SSRF (OIDC BCL 1.0 §2.6).
 * The outcome maps to the §2.7 HTTP response (200 Accepted / 400 Rejected).
 *
 * <p><strong>Audit (SL183, CWE-778, since 00.87.00).</strong> Every call leaves a trace, never
 * with the token: an accepted token ends each matching session with a {@code SessionInvalidated}
 * for the reason {@value FederatedLoginAudit#REASON_BACK_CHANNEL_LOGOUT} (the subject is the
 * token's {@code sub}, else its issuer) and an INFO line with the number of ended sessions; a
 * refused token is an {@code AccessDenied} on the route
 * {@value FederatedLoginAudit#BACK_CHANNEL_LOGOUT_ROUTE} with the code of the validator,
 * throttled like the refused OAuth2 callbacks, and a DEBUG line. The receiver publishes through
 * {@link FederatedLoginAudit#shared()} unless built with an audit of its own. Up to 00.86.00 the
 * class held neither a logger nor an audit call (decision SL183-D2).
 *
 * @since 00.79.10
 */
@ExperimentalJCustosApi
public final class BackChannelLogoutReceiver implements HasLogger {

  private final LogoutTokenValidator validator;
  private final SessionRegistry sessionRegistry;
  private final FederatedLoginAudit audit;

  public BackChannelLogoutReceiver(LogoutTokenValidator validator, SessionRegistry sessionRegistry) {
    this(validator, sessionRegistry, FederatedLoginAudit.shared());
  }

  /**
   * @param validator       validates the posted {@code logout_token}
   * @param sessionRegistry ends the matching RP sessions
   * @param audit           records every accepted and refused token
   * @since 00.87.00
   */
  public BackChannelLogoutReceiver(LogoutTokenValidator validator, SessionRegistry sessionRegistry,
                                   FederatedLoginAudit audit) {
    this.validator = Objects.requireNonNull(validator, "validator");
    this.sessionRegistry = Objects.requireNonNull(sessionRegistry, "sessionRegistry");
    this.audit = Objects.requireNonNull(audit, "audit");
  }

  public BackChannelLogoutOutcome receive(String logoutToken) {
    Objects.requireNonNull(logoutToken, "logoutToken");
    return validator.validate(logoutToken).fold(
        token -> new BackChannelLogoutOutcome.Accepted(terminate(token)),
        this::rejected);
  }

  private Set<String> terminate(BackChannelLogoutToken token) {
    Set<String> ended = sessionRegistry.terminate(token.issuer(), token.subject(), token.sid());
    logger().info("oidc/backchannel-logout-accepted: {} session(s) ended", ended.size());
    try {
      audit.backChannelLogoutAccepted(token.subject().orElse(token.issuer()), ended);
    } catch (RuntimeException auditFailure) {
      // the sessions are ended regardless
      logger().warn("oidc/backchannel-logout-audit-failed: ({})",
          auditFailure.getClass().getName());
    }
    return ended;
  }

  private BackChannelLogoutOutcome rejected(LogoutTokenValidationError error) {
    logger().debug("oidc/backchannel-logout-rejected: {}", error.code());
    try {
      audit.backChannelLogoutRejected(error.code());
    } catch (RuntimeException auditFailure) {
      // the token is refused regardless
      logger().warn("oidc/backchannel-logout-audit-failed: ({})",
          auditFailure.getClass().getName());
    }
    return new BackChannelLogoutOutcome.Rejected(error);
  }
}
