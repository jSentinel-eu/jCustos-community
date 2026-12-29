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

import java.util.Objects;
import java.util.Optional;
import java.util.SequencedMap;

/**
 * ER34 (CWE-1041): the one place that knows, for every {@link AuditEvent} record, which
 * component names the principal and which fields an audit line carries in which order.
 *
 * <p>Until 00.87.00 {@link LoggingAuditSink} and {@link AuditQuery} each enumerated every
 * record in a {@code switch} of their own, and the line named the same principal {@code user},
 * {@code username} or {@code subject} depending on the record. Both now consume this projection,
 * and the principal is always written under the key {@value #SUBJECT}: the account the event is
 * about - the authenticated subject, the name a login or credential check was attempted for, or
 * the account an administrator created or deleted. The record type ({@code type=}) tells these
 * apart.</p>
 *
 * <p>Rules of the projection, shared with {@link MultiFactorAuditEvent#auditFields()}:</p>
 * <ul>
 *   <li>the principal comes first, under {@value #SUBJECT}; the other fields follow in the order
 *       the line has always used;</li>
 *   <li>the timestamp is left out, and so is every absent ({@code null}) value;
 *       {@link LoggingAuditSink} writes the timestamp itself as {@code ts=} after these fields
 *       (SL006);</li>
 *   <li>enumerations appear by name, numbers and booleans as their decimal or literal text;</li>
 *   <li>a session id appears only as its {@link SessionRef} under {@value #SESSION_REF}
 *       (JS-SEC-079, CWE-532): the id in these events may be the live servlet session cookie,
 *       and anyone who reads the audit log could otherwise take over the session. A value the
 *       producer already reduced is kept as it is (JS-SEC-117);</li>
 *   <li>values are not scrubbed here; {@link LoggingAuditSink} scrubs every field it writes.</li>
 * </ul>
 *
 * <p>Package-private on purpose: the projection is an implementation detail of the core sinks
 * and queries, not API, and may gain fields with any record.</p>
 *
 * @since 00.87.00
 */
final class AuditEventFields {

  /** Key of the principal in every projection and on every audit line. */
  static final String SUBJECT = "subject";

  /** Key of the session reference; never the raw session id. */
  static final String SESSION_REF = "sessionRef";

  /**
   * Key of the bundle count of a record whose producer bundles refusals (SL011, SL206); present
   * for a bundle of two or more only.
   */
  static final String REFUSALS = "refusals";

  // Keys that more than one record writes; a key of a single record stays inline in the table.
  private static final String REASON = "reason";
  private static final String CLIENT = "client";
  private static final String BY = "by";
  private static final String TOKEN_HASH = "tokenHash";
  private static final String ROUTE = "route";
  private static final String FROM = "from";
  private static final String TO = "to";
  private static final String TENANT = "tenant";
  private static final String SCOPE = "scope";
  private static final String ROLE = "role";
  private static final String KEY_NAME = "keyName";
  private static final String KEY_HASH = "keyHash";
  private static final String KEY_HASH_PREFIX = "keyHashPrefix";
  private static final String POLICY = "policy";
  private static final String EMAIL = "email";

  private AuditEventFields() {
    throw new AssertionError("no instances");
  }

  /**
   * The principal and the ordered fields of one event.
   *
   * @param principal the account the event is about; empty when the record has none
   *                  ({@link BootstrapTokenRejected}, {@link BootstrapStateReset},
   *                  {@link BootstrapSetupRejected}, {@link BootstrapTokenDiscarded},
   *                  {@link CredentialMassStatusChanged}) or the producer
   *                  could not determine it
   * @param fields    the fields in line order, the principal first under {@value #SUBJECT};
   *                  unmodifiable, never {@code null}
   */
  record Projection(Optional<String> principal, SequencedMap<String, String> fields) {

    Projection {
      Objects.requireNonNull(principal, "principal");
      Objects.requireNonNull(fields, "fields");
    }
  }

  /**
   * Projects an event onto its principal and its ordered fields.
   *
   * @param event the event; non-null
   * @return the projection, never {@code null}
   */
  static Projection of(AuditEvent event) {
    Objects.requireNonNull(event, "event");
    SequencedMap<String, String> fields = fields(event).build();
    return new Projection(Optional.ofNullable(fields.get(SUBJECT)), fields);
  }

  private static AuditValues.Fields fields(AuditEvent event) {
    AuditValues.Fields f = new AuditValues.Fields();
    return switch (event) {
      case LoginSucceeded e -> f.put(SUBJECT, e.username())
          .put(CLIENT, e.clientAddress())
          .put(SESSION_REF, sessionRef(e.sessionId()));
      case LoginFailed e -> f.put(SUBJECT, e.username())
          .put(CLIENT, e.clientAddress())
          .put(REASON, e.reason());
      case LogoutPerformed e -> f.put(SUBJECT, e.subjectId())
          .put(SESSION_REF, sessionRef(e.sessionId()))
          .put(SCOPE, e.scope());
      case LogoutIncomplete e -> f.put(SUBJECT, e.subjectId())
          .put(SESSION_REF, sessionRef(e.sessionId()))
          .put(SCOPE, e.scope())
          .put("failedListeners", e.failedListeners());
      case AccessGranted e -> f.put(SUBJECT, e.subjectId())
          .put(ROUTE, e.route());
      case AccessDenied e -> f.put(SUBJECT, e.subjectId())
          .put(ROUTE, e.route())
          .put(REASON, e.reason())
          // SL206: present for a bundle only - a single refusal keeps the line of 00.86.00
          .put(REFUSALS, e.refusals());
      case ActionDenied e -> f.put(SUBJECT, e.subjectId())
          .put("action", e.action());
      case BruteForceLimitReached e -> f.put(SUBJECT, e.username())
          .put(CLIENT, e.clientAddress())
          .put("failedAttempts", e.failedAttempts())
          .put("lockoutSeconds", e.lockoutDuration().toSeconds());
      case SessionCreated e -> f.put(SUBJECT, e.subjectId())
          .put(SESSION_REF, sessionRef(e.sessionId()));
      case SessionExpired e -> f.put(SUBJECT, e.subjectId())
          .put(SESSION_REF, sessionRef(e.sessionId()))
          .put(REASON, e.reason())
          .put(REFUSALS, e.refusals());
      case SessionInvalidated e -> f.put(SUBJECT, e.subjectId())
          .put(SESSION_REF, sessionRef(e.sessionId()))
          .put(REASON, e.reason())
          .put(REFUSALS, e.refusals());
      case SessionStale e -> f.put(SUBJECT, e.subjectId())
          .put(SESSION_REF, sessionRef(e.sessionId()))
          .put(ROUTE, e.route())
          .put("snapshot", e.snapshotVersion())
          .put("current", e.currentVersion());
      case RoleAssigned e -> f.put(SUBJECT, e.subjectId())
          .put(ROLE, e.role())
          .put(BY, e.assignedBy());
      case RoleRevoked e -> f.put(SUBJECT, e.subjectId())
          .put(ROLE, e.role())
          .put(BY, e.revokedBy());
      case UserCreated e -> f.put(SUBJECT, e.username())
          .put(ROLE, e.role())
          .put(BY, e.createdBy());
      case UserDeleted e -> f.put(SUBJECT, e.username())
          .put(BY, e.deletedBy());
      case BootstrapAdminCreated e -> f.put(SUBJECT, e.username())
          .put(CLIENT, e.clientAddress());
      case BootstrapTokenRejected e -> f.put(REASON, e.reason())
          .put(CLIENT, e.clientAddress());
      case BootstrapStateReset e -> f.put(TENANT, e.tenant())
          .put("recordRemoved", e.recordRemoved());
      case BootstrapSetupRejected e -> f.put(REASON, e.reason())
          .put(CLIENT, e.clientAddress());
      case BootstrapTokenDiscarded e -> f.put(REASON, e.reason());
      case PolicyEvaluated e -> f.put(SUBJECT, e.subjectId())
          .put(POLICY, e.policyName())
          .put("decision", e.decision())
          .put(REASON, e.reason());
      case StepUpChallenged e -> f.put(SUBJECT, e.subjectId())
          .put(ROUTE, e.route())
          .put("method", e.method())
          .put(REASON, e.reason());
      case PasswordResetRequested e -> f.put(SUBJECT, e.subjectId())
          .put(TOKEN_HASH, e.tokenHash());
      case PasswordResetCompleted e -> f.put(SUBJECT, e.subjectId())
          .put(TOKEN_HASH, e.tokenHash());
      case PasswordResetRejected e -> f.put(SUBJECT, e.subjectId())
          .put("selector", e.selector())
          .put(REASON, e.reason())
          // SL011: present for a bundle only - a single refusal keeps the line of 00.86.00
          .put(REFUSALS, e.refusals());
      case PasswordChanged e -> f.put(SUBJECT, e.subjectId());
      case PasswordChangeRejected e -> f.put(SUBJECT, e.subjectId())
          .put(REASON, e.reason())
          .put("violation", e.violation());
      case CompromisedPasswordCheckFailed e -> f.put(SUBJECT, e.subjectId())
          .put(REASON, e.reason())
          .put(POLICY, e.policy())
          .put("checker", e.checker())
          .put("accepted", e.accepted());
      case EmailVerificationRequested e -> f.put(SUBJECT, e.subjectId())
          .put(EMAIL, e.email())
          .put(TOKEN_HASH, e.tokenHash());
      case EmailVerified e -> f.put(SUBJECT, e.subjectId())
          .put(EMAIL, e.email())
          .put(TOKEN_HASH, e.tokenHash());
      case EmailVerificationRejected e -> f.put(SUBJECT, e.subjectId())
          .put(TOKEN_HASH, e.tokenHash())
          .put(REASON, e.reason())
          // SL011: present for a bundle only - a single refusal keeps the line of 00.86.00
          .put(REFUSALS, e.refusals());
      case ApiKeyUsed e -> f.put(SUBJECT, e.subjectId())
          .put(KEY_NAME, e.keyName())
          .put(KEY_HASH, e.keyHash());
      case ApiKeyDenied e -> f.put(SUBJECT, e.subjectId())
          .put(KEY_HASH, e.keyHash())
          .put(REASON, e.reason())
          // SL011: present for a bundle only - a single refusal keeps the line of 00.86.00
          .put(REFUSALS, e.refusals());
      case ApiKeyIssued e -> f.put(SUBJECT, e.subjectId())
          .put(TENANT, e.tenant())
          .put(KEY_NAME, e.keyName())
          .put(KEY_HASH_PREFIX, e.keyHashPrefix())
          .put("scopes", e.scopes())
          .put("expiresAt", e.expiresAt())
          .put(BY, e.issuedBy());
      case ApiKeyRevoked e -> f.put(SUBJECT, e.subjectId())
          .put(TENANT, e.tenant())
          .put(KEY_NAME, e.keyName())
          .put(KEY_HASH_PREFIX, e.keyHashPrefix())
          .put(REASON, e.reason())
          .put(BY, e.revokedBy());
      case TokenRotated e -> f.put(SUBJECT, e.subjectId())
          .put("oldHash", e.oldHash())
          .put("newHash", e.newHash());
      case RateLimitExceeded e -> f.put(SUBJECT, e.subjectId())
          .put(SCOPE, e.scope())
          .put("limit", e.limit())
          .put("windowSeconds", e.window().toSeconds())
          .put("eventsInWindow", e.eventsInWindow());
      case CredentialVerificationSucceeded e -> f.put(SUBJECT, e.username())
          .put(CLIENT, e.clientAddress())
          .put("algorithm", e.algorithm())
          .put("provider", e.providerId())
          .put("policyVersion", e.policyVersion())
          .put("pepper", e.pepperKeyIdPresent())
          .put("rehashRequired", e.rehashRequired());
      case CredentialVerificationFailed e -> f.put(SUBJECT, e.username())
          .put(CLIENT, e.clientAddress())
          .put("internalReason", e.internalAuditEventType());
      case CredentialRehashed e -> f.put(SUBJECT, e.username())
          .put(FROM, e.fromAlgorithm())
          .put(TO, e.toAlgorithm())
          .put(REASON, e.reason())
          .put("targetPolicyVersion", e.targetPolicyVersion());
      case CredentialStatusChanged e -> f.put(SUBJECT, e.username())
          .put(FROM, e.fromStatus())
          .put(TO, e.toStatus())
          .put(REASON, e.reason());
      // SL037: the summary of an emergency run names no single account; the operator who
      // authorised it is a field of its own, not the principal
      case CredentialMassStatusChanged e -> f.put("incident", e.incidentId())
          .put(REASON, e.reason())
          .put("authorisedBy", e.authorisedBy())
          .put("effectiveFrom", e.effectiveFrom())
          .put("effectiveTo", e.effectiveTo())
          .put(TO, e.targetStatus())
          .put("changed", e.changed())
          .put("alreadyAtTarget", e.alreadyAtTarget())
          .put("notFound", e.notFound())
          .put("stale", e.stale())
          .put("rotationRequired", e.rotationRequired())
          .put("auditFailures", e.auditFailures())
          .put("revocationFailures", e.revocationFailures());
      // 00.86.00: every record of the group lists its own fields under the same rules,
      // its subjectId() first under SUBJECT
      case MultiFactorAuditEvent e -> f.putAll(e.auditFields());
    };
  }

  private static String sessionRef(String sessionId) {
    return sessionId == null ? null : SessionRef.of(sessionId);
  }
}
