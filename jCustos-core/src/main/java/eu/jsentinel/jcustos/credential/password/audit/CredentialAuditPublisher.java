/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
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
package eu.jsentinel.jcustos.credential.password.audit;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.CredentialRehashed;
import eu.jsentinel.jcustos.audit.CredentialVerificationFailed;
import eu.jsentinel.jcustos.audit.CredentialVerificationSucceeded;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashResult;
import eu.jsentinel.jcustos.credential.password.RehashDecision;
import eu.jsentinel.jcustos.credential.password.RehashReason;

import java.time.Clock;
import java.time.Instant;
import java.util.Objects;

/**
 * Translates {@link CredentialVerificationResult}s into the new
 * credential audit events and pushes them through
 * {@link JCustosAuditService}.
 *
 * <p>The publisher <strong>never propagates</strong> audit-sink
 * exceptions to the caller (CWE-778 / CWE-693): publishing is
 * defence-in-depth, not a hard precondition. Sink failures are
 * swallowed so a misconfigured audit backend cannot turn into a
 * denial-of-service against successful logins. Since 00.87.00 (SC065) they go
 * through a {@link SafeAuditPublisher}: counted and reported as WARN
 * {@value SafeAuditPublisher#SINK_FAILURE_CODE} at most once per
 * {@link SafeAuditPublisher#WARNING_INTERVAL}, with the event type and the
 * exception class only - no exception message and no stack trace, not even on
 * {@code DEBUG}, because a sink may echo the user name or client address of
 * the event in them.</p>
 *
 * <p><strong>Where it is wired (SB19, since 00.84.30):</strong> the
 * pipeline knows neither the user nor the client, so the publisher is driven
 * by the login code &mdash; through
 * {@link eu.jsentinel.jcustos.credential.password.ConstantCostCredentialCheck#verify(java.util.Optional,
 * char[], eu.jsentinel.jcustos.credential.password.PasswordHashingService,
 * CredentialAuditPublisher, String, String)} and, after a successful
 * compare-and-swap of an outdated hash,
 * {@link #publishRehash(String, CredentialVerificationResult.Verified,
 * RehashDecision.Required, PasswordHashResult)}. The DX bootstrap builds one
 * over the audit service it configures and registers it through
 * {@code JCustosServiceResolver.setCredentialAuditPublisher(...)}, unless
 * {@code .audit(a -> a.credentialEvents(false))} switches it off. The
 * publisher takes its {@link JCustosAuditService} as a constructor argument;
 * it does not consult the resolver. Until 00.84.30 nothing constructed it,
 * so none of its events were ever written.</p>
 */
public final class CredentialAuditPublisher implements HasLogger {

  private final JCustosAuditService auditService;
  private final Clock clock;
  private final SafeAuditPublisher safeAudit =
      new SafeAuditPublisher(CredentialAuditPublisher.class);

  public CredentialAuditPublisher(JCustosAuditService auditService) {
    this(auditService, Clock.systemUTC());
  }

  public CredentialAuditPublisher(
      JCustosAuditService auditService, Clock clock) {
    this.auditService = Objects.requireNonNull(auditService, "auditService");
    this.clock = Objects.requireNonNull(clock, "clock");
  }

  /**
   * Publishes the appropriate audit event for the supplied verification
   * outcome.
   */
  public void publish(
      String username,
      String clientAddress,
      CredentialVerificationResult result,
      RehashDecision rehashDecision) {
    Objects.requireNonNull(username, "username");
    Objects.requireNonNull(result, "result");
    Objects.requireNonNull(rehashDecision, "rehashDecision");

    Instant now = Instant.now(clock);
    if (result instanceof CredentialVerificationResult.Verified verified) {
      safePublish(new CredentialVerificationSucceeded(
          now,
          username,
          clientAddress,
          verified.algorithm(),
          verified.providerId(),
          verified.policyVersion(),
          verified.pepperKeyId().isPresent(),
          rehashDecision instanceof RehashDecision.Required));
    } else if (result instanceof CredentialVerificationResult.Failed failed) {
      safePublish(new CredentialVerificationFailed(
          now,
          username,
          clientAddress,
          failed.internalAuditEventType()));
    }
  }

  /**
   * Publishes a {@link CredentialRehashed} event after a successful
   * compare-and-swap upgrade in the credential store.
   */
  public void publishRehash(
      String username,
      String fromAlgorithm,
      String toAlgorithm,
      RehashReason reason,
      int targetPolicyVersion) {
    Objects.requireNonNull(username, "username");
    safePublish(new CredentialRehashed(
        Instant.now(clock),
        username,
        fromAlgorithm,
        toAlgorithm,
        reason,
        targetPolicyVersion));
  }

  /**
   * Publishes a {@link CredentialRehashed} event for an outdated hash the
   * caller has just replaced: the algorithm before is the verified one, the
   * reason and the target policy version are the decision's, and the
   * algorithm after is the one of the fresh hash.
   *
   * @param username the user whose hash was replaced; non-null
   * @param verified the verification of the replaced hash; non-null
   * @param decision the decision that required the rehash; non-null
   * @param fresh    the hash that replaced it; non-null
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public void publishRehash(
      String username,
      CredentialVerificationResult.Verified verified,
      RehashDecision.Required decision,
      PasswordHashResult fresh) {
    Objects.requireNonNull(verified, "verified");
    Objects.requireNonNull(decision, "decision");
    Objects.requireNonNull(fresh, "fresh");
    publishRehash(username, verified.algorithm(), fresh.algorithm(),
        decision.reason(), decision.targetPolicyVersion());
  }

  private void safePublish(eu.jsentinel.jcustos.audit.AuditEvent event) {
    // R036: never let audit-sink failures break the login path (CWE-778), but a swallowed
    // failure is a security-relevant blind spot. SC065 (CWE-532, CWE-779): the shared guard
    // logs the event type and the exception class only, throttled - the failure's message and
    // stack trace may repeat the event, and a stream of failed logins sets the rate.
    safeAudit.publish(auditService, event);
  }

}
