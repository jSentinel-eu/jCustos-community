package eu.jsentinel.jcustos.events.integration;

/*-
 * #%L
 * jCustos Events — Security Event Bus core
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

import eu.jsentinel.jcustos.audit.AuditCorrelation;
import eu.jsentinel.jcustos.audit.EmergencyAccessIssued;
import eu.jsentinel.jcustos.audit.EmergencyAccessRedeemed;
import eu.jsentinel.jcustos.audit.EmergencyAccessRejected;
import eu.jsentinel.jcustos.audit.EnrolmentLinkIssued;
import eu.jsentinel.jcustos.audit.EnrolmentLinkRedeemed;
import eu.jsentinel.jcustos.audit.EnrolmentLinkRejected;
import eu.jsentinel.jcustos.audit.FederatedStepUpSubjectMismatch;
import eu.jsentinel.jcustos.audit.MultiFactorAuditEvent;
import eu.jsentinel.jcustos.audit.RecoveryCodeRejected;
import eu.jsentinel.jcustos.audit.RecoveryCodeUsed;
import eu.jsentinel.jcustos.audit.RecoveryCodesGenerated;
import eu.jsentinel.jcustos.audit.SecondFactorFailedAfterPassword;
import eu.jsentinel.jcustos.audit.SecurityKeyRegistered;
import eu.jsentinel.jcustos.audit.SecurityKeyRegistrationRejected;
import eu.jsentinel.jcustos.audit.SecurityKeyRemoved;
import eu.jsentinel.jcustos.audit.SecurityKeyRequirementAdded;
import eu.jsentinel.jcustos.audit.SecurityKeyRequirementUnmet;
import eu.jsentinel.jcustos.audit.SecurityKeySignCountRegressed;
import eu.jsentinel.jcustos.audit.SecurityKeySignInFailed;
import eu.jsentinel.jcustos.audit.SecurityKeySignInSucceeded;
import eu.jsentinel.jcustos.audit.SecurityKeysReset;
import eu.jsentinel.jcustos.audit.StepUpSatisfied;
import eu.jsentinel.jcustos.audit.TotpEnrolled;
import eu.jsentinel.jcustos.audit.TotpEnrolmentRejected;
import eu.jsentinel.jcustos.audit.TotpRejected;
import eu.jsentinel.jcustos.audit.TotpReset;
import eu.jsentinel.jcustos.audit.TotpVerified;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.EventMetadata;
import eu.jsentinel.jcustos.events.api.EventType;
import eu.jsentinel.jcustos.events.api.JCustosEvent;
import eu.jsentinel.jcustos.events.api.JCustosEventSeverity;
import eu.jsentinel.jcustos.events.types.EmergencyAccessIssuedEvent;
import eu.jsentinel.jcustos.events.types.EmergencyAccessRedeemedEvent;
import eu.jsentinel.jcustos.events.types.EmergencyAccessRejectedEvent;
import eu.jsentinel.jcustos.events.types.EnrolmentLinkIssuedEvent;
import eu.jsentinel.jcustos.events.types.EnrolmentLinkRedeemedEvent;
import eu.jsentinel.jcustos.events.types.EnrolmentLinkRejectedEvent;
import eu.jsentinel.jcustos.events.types.FederatedStepUpSubjectMismatchEvent;
import eu.jsentinel.jcustos.events.types.RecoveryCodeRejectedEvent;
import eu.jsentinel.jcustos.events.types.RecoveryCodeUsedEvent;
import eu.jsentinel.jcustos.events.types.RecoveryCodesGeneratedEvent;
import eu.jsentinel.jcustos.events.types.SecondFactorFailedAfterPasswordEvent;
import eu.jsentinel.jcustos.events.types.SecurityKeyRegisteredEvent;
import eu.jsentinel.jcustos.events.types.SecurityKeyRegistrationRejectedEvent;
import eu.jsentinel.jcustos.events.types.SecurityKeyRemovedEvent;
import eu.jsentinel.jcustos.events.types.SecurityKeyRequirementAddedEvent;
import eu.jsentinel.jcustos.events.types.SecurityKeyRequirementUnmetEvent;
import eu.jsentinel.jcustos.events.types.SecurityKeySignCountRegressedEvent;
import eu.jsentinel.jcustos.events.types.SecurityKeySignInFailedEvent;
import eu.jsentinel.jcustos.events.types.SecurityKeySignInSucceededEvent;
import eu.jsentinel.jcustos.events.types.SecurityKeysResetEvent;
import eu.jsentinel.jcustos.events.types.StepUpSatisfiedEvent;
import eu.jsentinel.jcustos.events.types.TotpEnrolledEvent;
import eu.jsentinel.jcustos.events.types.TotpEnrolmentRejectedEvent;
import eu.jsentinel.jcustos.events.types.TotpRejectedEvent;
import eu.jsentinel.jcustos.events.types.TotpResetEvent;
import eu.jsentinel.jcustos.events.types.TotpVerifiedEvent;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.util.Objects;
import java.util.Set;

/**
 * Turns the {@link MultiFactorAuditEvent} records of 00.86.00 into their bus events, with the
 * severity the architecture assigns (Architecture 6.9): routine events {@code INFO}, warnings
 * {@code WARNING}, alarms ({@code SecurityKeySignCountRegressed}, the emergency access records,
 * {@code FederatedStepUpSubjectMismatch}) {@code CRITICAL}.
 *
 * <p>Every event carries the {@code SessionRef} of its record (where the record has one) and the
 * correlation id of the request, so that SIEM and webhook receivers can join it with the audit
 * trail. Link selectors stay in the audit trail and are not forwarded.</p>
 *
 * <p>The {@code switch} is exhaustive over the sealed group, so every audit record of the
 * group has an event; a record added to the group without an event does not compile.</p>
 *
 * <p>The security flows only audit; {@link MultiFactorAuditBusBridge} is the wiring that applies
 * this mapping to every record published through the audit service and puts the event on the
 * bus.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class MultiFactorEvents {

  /** Subject of the event when the audit record names no account. */
  public static final SubjectId UNKNOWN_SUBJECT = SubjectId.of("unknown");

  private static final Set<EventType> EVENT_TYPES = Set.of(
      SecurityKeyRegisteredEvent.TYPE,
      SecurityKeyRegistrationRejectedEvent.TYPE,
      SecurityKeyRemovedEvent.TYPE,
      SecurityKeySignInSucceededEvent.TYPE,
      SecurityKeySignInFailedEvent.TYPE,
      SecondFactorFailedAfterPasswordEvent.TYPE,
      SecurityKeySignCountRegressedEvent.TYPE,
      SecurityKeyRequirementAddedEvent.TYPE,
      SecurityKeyRequirementUnmetEvent.TYPE,
      StepUpSatisfiedEvent.TYPE,
      RecoveryCodesGeneratedEvent.TYPE,
      RecoveryCodeUsedEvent.TYPE,
      RecoveryCodeRejectedEvent.TYPE,
      SecurityKeysResetEvent.TYPE,
      EnrolmentLinkIssuedEvent.TYPE,
      EnrolmentLinkRedeemedEvent.TYPE,
      EnrolmentLinkRejectedEvent.TYPE,
      EmergencyAccessIssuedEvent.TYPE,
      EmergencyAccessRedeemedEvent.TYPE,
      EmergencyAccessRejectedEvent.TYPE,
      TotpEnrolledEvent.TYPE,
      TotpEnrolmentRejectedEvent.TYPE,
      TotpVerifiedEvent.TYPE,
      TotpRejectedEvent.TYPE,
      TotpResetEvent.TYPE,
      FederatedStepUpSubjectMismatchEvent.TYPE);

  private MultiFactorEvents() {
    throw new AssertionError("no instances");
  }

  /**
   * The bus event of an audit record raised in the current request: the correlation id is the
   * one {@link AuditCorrelation#current()} holds for the calling thread, or none outside a
   * request scope.
   *
   * @param audit  the audit record; non-null
   * @param tenant the tenant the event belongs to; non-null
   * @return the event, with the record's timestamp and subject and the severity of its level
   */
  public static JCustosEvent from(MultiFactorAuditEvent audit, TenantId tenant) {
    return from(audit, tenant, AuditCorrelation.current().orElse(null));
  }

  /**
   * The bus event of an audit record with an explicit correlation id, for example the one of the
   * {@link eu.jsentinel.jcustos.audit.AuditEnvelope} a stored record came with.
   *
   * @param audit         the audit record; non-null
   * @param tenant        the tenant the event belongs to; non-null
   * @param correlationId the correlation id of the request the record was made in, or
   *                      {@code null}
   * @return the event, with the record's timestamp, subject, session reference and correlation
   *     id and the severity of its level
   */
  public static JCustosEvent from(MultiFactorAuditEvent audit, TenantId tenant,
                                  String correlationId) {
    Objects.requireNonNull(audit, "audit");
    Objects.requireNonNull(tenant, "tenant");
    EventMetadata metadata = EventMetadata.create(tenant,
        audit.subjectId() == null ? UNKNOWN_SUBJECT : SubjectId.of(audit.subjectId()),
        audit.timestamp(), severityOf(audit));
    return switch (audit) {
      case SecurityKeyRegistered e -> SecurityKeyRegisteredEvent.from(metadata, e, correlationId);
      case SecurityKeyRegistrationRejected e -> SecurityKeyRegistrationRejectedEvent.from(metadata, e, correlationId);
      case SecurityKeyRemoved e -> SecurityKeyRemovedEvent.from(metadata, e, correlationId);
      case SecurityKeySignInSucceeded e -> SecurityKeySignInSucceededEvent.from(metadata, e, correlationId);
      case SecurityKeySignInFailed e -> SecurityKeySignInFailedEvent.from(metadata, e, correlationId);
      case SecondFactorFailedAfterPassword e -> SecondFactorFailedAfterPasswordEvent.from(metadata, e, correlationId);
      case SecurityKeySignCountRegressed e -> SecurityKeySignCountRegressedEvent.from(metadata, e, correlationId);
      case SecurityKeyRequirementAdded e -> SecurityKeyRequirementAddedEvent.from(metadata, e, correlationId);
      case SecurityKeyRequirementUnmet e -> SecurityKeyRequirementUnmetEvent.from(metadata, e, correlationId);
      case StepUpSatisfied e -> StepUpSatisfiedEvent.from(metadata, e, correlationId);
      case RecoveryCodesGenerated e -> RecoveryCodesGeneratedEvent.from(metadata, e, correlationId);
      case RecoveryCodeUsed e -> RecoveryCodeUsedEvent.from(metadata, e, correlationId);
      case RecoveryCodeRejected e -> RecoveryCodeRejectedEvent.from(metadata, e, correlationId);
      case SecurityKeysReset e -> SecurityKeysResetEvent.from(metadata, e, correlationId);
      case EnrolmentLinkIssued e -> EnrolmentLinkIssuedEvent.from(metadata, e, correlationId);
      case EnrolmentLinkRedeemed e -> EnrolmentLinkRedeemedEvent.from(metadata, e, correlationId);
      case EnrolmentLinkRejected e -> EnrolmentLinkRejectedEvent.from(metadata, e, correlationId);
      case EmergencyAccessIssued e -> EmergencyAccessIssuedEvent.from(metadata, e, correlationId);
      case EmergencyAccessRedeemed e -> EmergencyAccessRedeemedEvent.from(metadata, e, correlationId);
      case EmergencyAccessRejected e -> EmergencyAccessRejectedEvent.from(metadata, e, correlationId);
      case TotpEnrolled e -> TotpEnrolledEvent.from(metadata, e, correlationId);
      case TotpEnrolmentRejected e -> TotpEnrolmentRejectedEvent.from(metadata, e, correlationId);
      case TotpVerified e -> TotpVerifiedEvent.from(metadata, e, correlationId);
      case TotpRejected e -> TotpRejectedEvent.from(metadata, e, correlationId);
      case TotpReset e -> TotpResetEvent.from(metadata, e, correlationId);
      case FederatedStepUpSubjectMismatch e -> FederatedStepUpSubjectMismatchEvent.from(metadata, e, correlationId);
    };
  }

  /**
   * The event types {@link #from(MultiFactorAuditEvent, TenantId)} produces, one per record of
   * the group - for the producer policy of the bus the {@link MultiFactorAuditBusBridge}
   * publishes on ({@code AllowListProducerPolicy.builder().allow(producer, type)} for each).
   *
   * @return the 26 event types; unmodifiable
   * @since 00.86.00
   */
  public static Set<EventType> eventTypes() {
    return EVENT_TYPES;
  }

  /**
   * The severity of an audit record (Architecture 6.9).
   *
   * @param audit the audit record; non-null
   * @return {@code INFO}, {@code WARNING} or {@code CRITICAL}
   */
  public static JCustosEventSeverity severityOf(MultiFactorAuditEvent audit) {
    Objects.requireNonNull(audit, "audit");
    return switch (audit) {
      case SecurityKeyRegistered ignored -> JCustosEventSeverity.INFO;
      case SecurityKeyRemoved ignored -> JCustosEventSeverity.INFO;
      case SecurityKeySignInSucceeded ignored -> JCustosEventSeverity.INFO;
      case SecurityKeyRequirementAdded ignored -> JCustosEventSeverity.INFO;
      case StepUpSatisfied ignored -> JCustosEventSeverity.INFO;
      case RecoveryCodesGenerated ignored -> JCustosEventSeverity.INFO;
      case RecoveryCodeUsed ignored -> JCustosEventSeverity.INFO;
      case EnrolmentLinkIssued ignored -> JCustosEventSeverity.INFO;
      case EnrolmentLinkRedeemed ignored -> JCustosEventSeverity.INFO;
      case TotpEnrolled ignored -> JCustosEventSeverity.INFO;
      case TotpVerified ignored -> JCustosEventSeverity.INFO;
      case SecurityKeyRegistrationRejected ignored -> JCustosEventSeverity.WARNING;
      case SecurityKeySignInFailed ignored -> JCustosEventSeverity.WARNING;
      case SecondFactorFailedAfterPassword ignored -> JCustosEventSeverity.WARNING;
      case SecurityKeyRequirementUnmet ignored -> JCustosEventSeverity.WARNING;
      case RecoveryCodeRejected ignored -> JCustosEventSeverity.WARNING;
      case SecurityKeysReset ignored -> JCustosEventSeverity.WARNING;
      case EnrolmentLinkRejected ignored -> JCustosEventSeverity.WARNING;
      case TotpEnrolmentRejected ignored -> JCustosEventSeverity.WARNING;
      case TotpRejected ignored -> JCustosEventSeverity.WARNING;
      case TotpReset ignored -> JCustosEventSeverity.WARNING;
      case SecurityKeySignCountRegressed ignored -> JCustosEventSeverity.CRITICAL;
      case EmergencyAccessIssued ignored -> JCustosEventSeverity.CRITICAL;
      case EmergencyAccessRedeemed ignored -> JCustosEventSeverity.CRITICAL;
      case EmergencyAccessRejected ignored -> JCustosEventSeverity.CRITICAL;
      case FederatedStepUpSubjectMismatch ignored -> JCustosEventSeverity.CRITICAL;
    };
  }
}
