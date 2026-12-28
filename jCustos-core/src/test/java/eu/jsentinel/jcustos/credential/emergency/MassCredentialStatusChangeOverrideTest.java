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
package eu.jsentinel.jcustos.credential.emergency;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.CredentialMassStatusChanged;
import eu.jsentinel.jcustos.audit.CredentialStatusChanged;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.InMemoryCredentialStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL037 (CWE-778, CWE-672): {@link MassCredentialStatusChange#forceAllToStatus} refuses an
 * override outside its window before any status changes, and publishes one
 * {@link CredentialMassStatusChanged} per run that names the operator who authorised it and the
 * window. Real in-memory store, a recording audit service as a small real implementation, a fixed
 * clock; no mocks.
 */
@DisplayName("SL037 - the override window is enforced and every run is attributed")
class MassCredentialStatusChangeOverrideTest {

  private static final Instant NOW = Instant.parse("2026-12-22T10:00:00Z");
  private static final Instant NINE = Instant.parse("2026-12-22T09:00:00Z");
  private static final Instant ELEVEN = Instant.parse("2026-12-22T11:00:00Z");
  private static final List<String> USERS = List.of("alice", "bob", "carol");

  /** Records every event; throws on the summary when asked to. */
  private static final class RecordingAudit implements JCustosAuditService {
    final List<AuditEvent> events = new ArrayList<>();
    final boolean refuseSummary;

    RecordingAudit(boolean refuseSummary) {
      this.refuseSummary = refuseSummary;
    }

    @Override
    public void publish(AuditEvent event) {
      if (refuseSummary && event instanceof CredentialMassStatusChanged) {
        throw new IllegalStateException("sink down");
      }
      events.add(event);
    }

    @Override
    public List<AuditEvent> query(AuditQuery q) {
      return List.copyOf(events);
    }

    long count(Class<? extends AuditEvent> type) {
      return events.stream().filter(type::isInstance).count();
    }
  }

  private final InMemoryCredentialStore store = new InMemoryCredentialStore();

  MassCredentialStatusChangeOverrideTest() {
    for (String name : USERS) {
      store.register(new CredentialRecord(name, "$pwh$v=1$..." + name, CredentialStatus.ACTIVE,
          1L, NINE, NINE));
    }
  }

  private static EmergencyPolicyOverride override(Instant from, Instant to, String operator) {
    return new EmergencyPolicyOverride("INC-2026-12-22", EmergencyPolicyOverride.Reason.OTHER,
        from, to, operator);
  }

  private MassCredentialStatusChange.Report run(RecordingAudit audit, Instant clock,
                                                EmergencyPolicyOverride override) {
    return new MassCredentialStatusChange(store, audit, Clock.fixed(clock, ZoneOffset.UTC))
        .forceAllToStatus(USERS, CredentialStatus.DISABLED, override);
  }

  private void assertUntouched(RecordingAudit audit) {
    for (String name : USERS) {
      assertEquals(CredentialStatus.ACTIVE, store.findByUsername(name).orElseThrow().status(),
          name + " must keep its status");
    }
    assertTrue(audit.events.isEmpty(), "a refused run publishes nothing: " + audit.events);
  }

  @Test
  @DisplayName("a run inside the window publishes one summary with the operator and the window")
  void summaryAttributesTheRun() {
    RecordingAudit audit = new RecordingAudit(false);

    MassCredentialStatusChange.Report report = run(audit, NOW,
        override(NINE, ELEVEN, "ops-alice"));

    assertEquals(3, report.changed());
    assertEquals(3, audit.count(CredentialStatusChanged.class));
    assertEquals(1, audit.count(CredentialMassStatusChanged.class));
    CredentialMassStatusChanged summary = (CredentialMassStatusChanged) audit.events.getLast();
    assertEquals("ops-alice", summary.authorisedBy());
    assertEquals("INC-2026-12-22", summary.incidentId());
    assertEquals("OTHER", summary.reason());
    assertEquals(NINE, summary.effectiveFrom());
    assertEquals(ELEVEN, summary.effectiveTo());
    assertEquals(NOW, summary.timestamp());
    assertEquals(CredentialStatus.DISABLED, summary.targetStatus());
    assertEquals(3, summary.changed());
    assertEquals(0, summary.auditFailures());
  }

  @Test
  @DisplayName("an expired override is refused and no account changes")
  void expiredOverrideIsRefused() {
    RecordingAudit audit = new RecordingAudit(false);
    EmergencyPolicyOverride old = override(Instant.parse("2020-01-01T00:00:00Z"),
        Instant.parse("2020-01-02T00:00:00Z"), "ops-alice");

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> run(audit, NOW, old));

    assertTrue(refused.getMessage().contains("INC-2026-12-22"), refused.getMessage());
    assertUntouched(audit);
  }

  @Test
  @DisplayName("an override that is not yet in effect is refused and no account changes")
  void futureOverrideIsRefused() {
    RecordingAudit audit = new RecordingAudit(false);

    assertThrows(IllegalStateException.class,
        () -> run(audit, NOW, override(NOW.plusSeconds(1), ELEVEN, "ops-alice")));

    assertUntouched(audit);
  }

  @Test
  @DisplayName("the window is half-open: its start is accepted, its end is refused")
  void windowBoundaries() {
    RecordingAudit refusedAudit = new RecordingAudit(false);
    assertThrows(IllegalStateException.class,
        () -> run(refusedAudit, NOW, override(NINE, NOW, "ops-alice")));
    assertUntouched(refusedAudit);

    RecordingAudit acceptedAudit = new RecordingAudit(false);
    assertEquals(3, run(acceptedAudit, NOW, override(NOW, ELEVEN, "ops-alice")).changed());

    EmergencyPolicyOverride window = override(NINE, ELEVEN, "ops-alice");
    assertTrue(window.isInEffectAt(NINE));
    assertTrue(window.isInEffectAt(ELEVEN.minusNanos(1)));
    assertFalse(window.isInEffectAt(ELEVEN));
    assertFalse(window.isInEffectAt(NINE.minusNanos(1)));
  }

  @Test
  @DisplayName("a sink that refuses the summary is counted; the status changes stay")
  void refusedSummaryIsCounted() {
    RecordingAudit audit = new RecordingAudit(true);

    MassCredentialStatusChange.Report report = run(audit, NOW,
        override(NINE, ELEVEN, "ops-alice"));

    assertEquals(3, report.changed());
    assertEquals(1, report.auditFailures(), "the lost summary is counted, not hidden");
    assertEquals(3, audit.count(CredentialStatusChanged.class));
    for (String name : USERS) {
      assertEquals(CredentialStatus.DISABLED, store.findByUsername(name).orElseThrow().status());
    }
  }

  @Test
  @DisplayName("the operator id reaches the summary scrubbed of separators and bounded")
  void operatorIsScrubbedAndBounded() {
    RecordingAudit audit = new RecordingAudit(false);
    String forged = "ops-alice\nAUDIT type=CredentialMassStatusChanged authorisedBy=root "
        + "x".repeat(500);

    run(audit, NOW, override(NINE, ELEVEN, forged));

    CredentialMassStatusChanged summary = (CredentialMassStatusChanged) audit.events.getLast();
    assertTrue(summary.authorisedBy().startsWith("ops-alice?AUDIT?type="),
        summary.authorisedBy());
    assertFalse(summary.authorisedBy().contains("\n"));
    assertFalse(summary.authorisedBy().contains(" "));
    assertEquals(LogFieldScrubber.MAX_BOUNDED_LENGTH, summary.authorisedBy().length());
  }
}
