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
import eu.jsentinel.jcustos.audit.MultiFactorAuditEvent;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.audit.SecurityKeySignInFailed;
import eu.jsentinel.jcustos.audit.ProofUse;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.EventType;
import eu.jsentinel.jcustos.events.api.JCustosEvent;
import eu.jsentinel.jcustos.events.api.JCustosEventCategory;
import eu.jsentinel.jcustos.events.api.JCustosEventSeverity;
import eu.jsentinel.jcustos.events.codec.CanonicalJCustosEventPayload;
import eu.jsentinel.jcustos.events.codec.RecordReflectionCanonicalizer;
import eu.jsentinel.jcustos.events.types.EmailVerifiedEvent;
import eu.jsentinel.jcustos.events.types.LoginSucceededEvent;
import eu.jsentinel.jcustos.events.types.StepUpRequiredEvent;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.lang.reflect.RecordComponent;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The bus events of the 00.86.00 audit records (Architecture 6.9): one event type per record,
 * the severity of the architecture's level, the record's subject and time, and a payload the
 * canonical codec can sign. No mocks.
 */
@DisplayName("S2a: MultiFactorEvents")
class MultiFactorEventsTest {

  private static final TenantId ACME = new TenantId("acme");

  private static final String CORRELATION_ID = "corr-2026-12-13-0001";

  /** Severity and category per record, as Architecture 6.9 assigns them. */
  private static final Map<String, List<Object>> EXPECTED = Map.ofEntries(
        Map.entry("SecurityKeyRegistered", List.of(JCustosEventSeverity.INFO, JCustosEventCategory.DEVICE)),
        Map.entry("SecurityKeyRegistrationRejected", List.of(JCustosEventSeverity.WARNING, JCustosEventCategory.DEVICE)),
        Map.entry("SecurityKeyRemoved", List.of(JCustosEventSeverity.INFO, JCustosEventCategory.DEVICE)),
        Map.entry("SecurityKeySignInSucceeded", List.of(JCustosEventSeverity.INFO, JCustosEventCategory.AUTHENTICATION)),
        Map.entry("SecurityKeySignInFailed", List.of(JCustosEventSeverity.WARNING, JCustosEventCategory.AUTHENTICATION)),
        Map.entry("SecondFactorFailedAfterPassword", List.of(JCustosEventSeverity.WARNING, JCustosEventCategory.AUTHENTICATION)),
        Map.entry("SecurityKeySignCountRegressed", List.of(JCustosEventSeverity.CRITICAL, JCustosEventCategory.INTEGRITY)),
        Map.entry("SecurityKeyRequirementAdded", List.of(JCustosEventSeverity.INFO, JCustosEventCategory.ROLE)),
        Map.entry("SecurityKeyRequirementUnmet", List.of(JCustosEventSeverity.WARNING, JCustosEventCategory.ROLE)),
        Map.entry("StepUpSatisfied", List.of(JCustosEventSeverity.INFO, JCustosEventCategory.AUTHORIZATION)),
        Map.entry("RecoveryCodesGenerated", List.of(JCustosEventSeverity.INFO, JCustosEventCategory.TOKEN)),
        Map.entry("RecoveryCodeUsed", List.of(JCustosEventSeverity.INFO, JCustosEventCategory.AUTHENTICATION)),
        Map.entry("RecoveryCodeRejected", List.of(JCustosEventSeverity.WARNING, JCustosEventCategory.AUTHENTICATION)),
        Map.entry("SecurityKeysReset", List.of(JCustosEventSeverity.WARNING, JCustosEventCategory.ADMIN)),
        Map.entry("EnrolmentLinkIssued", List.of(JCustosEventSeverity.INFO, JCustosEventCategory.ADMIN)),
        Map.entry("EnrolmentLinkRedeemed", List.of(JCustosEventSeverity.INFO, JCustosEventCategory.ADMIN)),
        Map.entry("EnrolmentLinkRejected", List.of(JCustosEventSeverity.WARNING, JCustosEventCategory.ADMIN)),
        Map.entry("EmergencyAccessIssued", List.of(JCustosEventSeverity.CRITICAL, JCustosEventCategory.ADMIN)),
        Map.entry("EmergencyAccessRedeemed", List.of(JCustosEventSeverity.CRITICAL, JCustosEventCategory.ADMIN)),
        Map.entry("EmergencyAccessRejected", List.of(JCustosEventSeverity.CRITICAL, JCustosEventCategory.ADMIN)),
        Map.entry("TotpEnrolled", List.of(JCustosEventSeverity.INFO, JCustosEventCategory.DEVICE)),
        Map.entry("TotpEnrolmentRejected", List.of(JCustosEventSeverity.WARNING, JCustosEventCategory.DEVICE)),
        Map.entry("TotpVerified", List.of(JCustosEventSeverity.INFO, JCustosEventCategory.AUTHENTICATION)),
        Map.entry("TotpRejected", List.of(JCustosEventSeverity.WARNING, JCustosEventCategory.AUTHENTICATION)),
        Map.entry("TotpReset", List.of(JCustosEventSeverity.WARNING, JCustosEventCategory.ADMIN)),
        Map.entry("FederatedStepUpSubjectMismatch", List.of(JCustosEventSeverity.CRITICAL, JCustosEventCategory.AUTHENTICATION)));

  @TestFactory
  @DisplayName("every record maps to its event with severity, category, subject and time")
  Stream<DynamicTest> mapsEveryRecord() {
    return MultiFactorAuditSamples.all().stream().map(audit -> DynamicTest.dynamicTest(
        audit.getClass().getSimpleName(), () -> {
          String name = audit.getClass().getSimpleName();
          JCustosEvent event = MultiFactorEvents.from(audit, ACME, CORRELATION_ID);
          assertEquals(name + "Event", event.getClass().getSimpleName());
          assertEquals(EventType.of(name), event.eventType());
          assertEquals(EXPECTED.get(name).get(0), event.severity());
          assertEquals(EXPECTED.get(name).get(0), MultiFactorEvents.severityOf(audit));
          assertEquals(EXPECTED.get(name).get(1), event.category());
          assertEquals(ACME, event.tenantId());
          assertEquals(SubjectId.of("alice"), event.subjectId());
          assertEquals(audit.timestamp(), event.occurredAt());
          assertFieldsCopied(audit, event);
          CanonicalJCustosEventPayload payload =
              new RecordReflectionCanonicalizer().canonicalize(event);
          assertEquals(name, payload.eventType());
          assertFalse(payload.attributes().toString().contains("sid-1"));
          assertEquals(CORRELATION_ID, payload.attributes().get("correlationId"), name);
          if (audit instanceof EmergencyAccessIssued) {
            assertFalse(payload.attributes().containsKey("sessionRef"), name);
          } else {
            assertTrue(payload.attributes().get("sessionRef").contains(SessionRef.of("sid-1")),
                name);
          }
          assertFalse(payload.attributes().containsKey("selector"), name);
          assertFalse(payload.attributes().toString().contains("selector-1"), name);
        }));
  }

  @Test
  @DisplayName("the table covers every record of the group")
  void tableCoversGroup() {
    assertEquals(MultiFactorAuditEvent.class.getPermittedSubclasses().length, EXPECTED.size());
    assertEquals(EXPECTED.size(), MultiFactorAuditSamples.all().size());
  }

  @Test
  @DisplayName("a record without subject maps to the unknown subject")
  void unknownSubject() {
    SecurityKeySignInFailed unknown = new SecurityKeySignInFailed(MultiFactorAuditSamples.T0,
        null, null, ProofUse.PASSWORDLESS, "webauthn/credential-unknown", null, null);
    JCustosEvent event = MultiFactorEvents.from(unknown, ACME);
    assertEquals(MultiFactorEvents.UNKNOWN_SUBJECT, event.subjectId());
    assertEquals(JCustosEventSeverity.WARNING, event.severity());
  }

  @Test
  @DisplayName("null arguments are refused")
  void nulls() {
    MultiFactorAuditEvent audit = MultiFactorAuditSamples.all().getFirst();
    assertThrows(NullPointerException.class, () -> MultiFactorEvents.from(null, ACME));
    assertThrows(NullPointerException.class, () -> MultiFactorEvents.from(audit, null));
    assertThrows(NullPointerException.class, () -> MultiFactorEvents.severityOf(null));
  }

  @Test
  @DisplayName("the new event type names clash with no shipped name")
  void typeNamesUnique() {
    Set<String> names = new HashSet<>(Set.of(LoginSucceededEvent.TYPE.value(),
        EmailVerifiedEvent.TYPE.value(), StepUpRequiredEvent.TYPE.value()));
    for (MultiFactorAuditEvent audit : MultiFactorAuditSamples.all()) {
      assertTrue(names.add(MultiFactorEvents.from(audit, ACME).eventType().value()),
          audit.getClass().getSimpleName());
    }
  }

  @Test
  @DisplayName("without an explicit id the event takes the correlation id of the request scope")
  void correlationFromScope() {
    MultiFactorAuditEvent audit = MultiFactorAuditSamples.all().getFirst();
    try (AuditCorrelation.Scope ignored = AuditCorrelation.open(CORRELATION_ID)) {
      assertEquals(CORRELATION_ID, correlationIdOf(MultiFactorEvents.from(audit, ACME)));
    }
    AuditCorrelation.resetCurrentThread();
    assertNull(correlationIdOf(MultiFactorEvents.from(audit, ACME)));
    assertNull(correlationIdOf(MultiFactorEvents.from(audit, ACME, " ")));
  }

  @Test
  @DisplayName("an event built by hand carries a SessionRef, never a raw session id")
  void eventReducesRawSessionId() {
    eu.jsentinel.jcustos.events.types.TotpVerifiedEvent event =
        new eu.jsentinel.jcustos.events.types.TotpVerifiedEvent(
            eu.jsentinel.jcustos.events.api.EventMetadata.create(ACME, SubjectId.of("alice"),
                MultiFactorAuditSamples.T0, JCustosEventSeverity.INFO),
            ProofUse.STEP_UP.name(), "raw-session-id", null);
    assertEquals(SessionRef.of("raw-session-id"), event.sessionRef());
    assertNull(event.correlationId());
  }

  private static String correlationIdOf(JCustosEvent event) {
    try {
      return (String) event.getClass().getMethod("correlationId").invoke(event);
    } catch (ReflectiveOperationException e) {
      throw new AssertionError(e);
    }
  }

  /** Every event component (but the metadata) carries the audit component of the same name. */
  private static void assertFieldsCopied(MultiFactorAuditEvent audit, JCustosEvent event)
      throws ReflectiveOperationException {
    for (RecordComponent component : event.getClass().getRecordComponents()) {
      if (component.getName().equals("metadata")) {
        continue;
      }
      if (component.getName().equals("correlationId")) {
        assertEquals(CORRELATION_ID, component.getAccessor().invoke(event));
        continue;
      }
      Object eventValue = component.getAccessor().invoke(event);
      Object auditValue = audit.getClass().getMethod(component.getName()).invoke(audit);
      Object expected = auditValue instanceof Enum<?> e ? e.name()
          : auditValue instanceof String || auditValue instanceof Number
              || auditValue instanceof Boolean ? auditValue
          : String.valueOf(auditValue);
      assertEquals(expected, eventValue, component.getName());
    }
  }
}
