/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.dx.bootstrap;

import eu.jsentinel.jcustos.audit.AuditEnvelope;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditEventStore;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.InMemoryAuditEventStore;
import eu.jsentinel.jcustos.audit.StoreBackedJCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.dx.internal.AbstractJCustosBootstrap;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB66 (CWE-770, CWE-400): the bootstrap reports an unbounded
 * {@link InMemoryAuditEventStore} behind {@code .storeBacked(...)} as
 * {@code audit/in-memory-store-unbounded} - WARNING in PRODUCTION, ERROR in
 * STRICT, nothing in the other modes. Drives the real
 * {@link AbstractJCustosBootstrap#applyAuditConfiguration} through a minimal
 * concrete adapter with the same error gate as the shipped adapters. No mocks.
 */
@DisplayName("audit/in-memory-store-unbounded (SB66)")
class AuditInMemoryStoreDiagnosticTest {

  private static final String CODE = "audit/in-memory-store-unbounded";

  @BeforeEach
  @AfterEach
  void resetResolver() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("PRODUCTION: the unbounded store is reported as WARNING and the audit service is registered")
  void productionWarnsAndRegisters() {
    JCustosRuntime runtime = new AuditOnlyBootstrap()
        .mode(JCustosBootstrapMode.PRODUCTION)
        .audit(a -> a.storeBacked(new InMemoryAuditEventStore()))
        .install();

    List<JCustosBootstrapWarning> findings = findings(runtime.warnings());
    assertEquals(1, findings.size(), runtime.warnings().toString());
    assertEquals(Severity.WARNING, findings.getFirst().severity());
    assertTrue(findings.getFirst().message().contains("purgeOlderThan"));
    assertInstanceOf(StoreBackedJCustosAuditService.class,
        JCustosServiceResolver.findJCustosAuditService().orElseThrow());
  }

  @Test
  @DisplayName("STRICT: the unbounded store is reported as ERROR and the start is refused")
  void strictRefusesTheStart() {
    JCustosBootstrapException ex = assertThrows(JCustosBootstrapException.class,
        () -> new AuditOnlyBootstrap()
            .mode(JCustosBootstrapMode.STRICT)
            .audit(a -> a.storeBacked(new InMemoryAuditEventStore()))
            .install());

    List<JCustosBootstrapWarning> findings = findings(ex.warnings());
    assertEquals(1, findings.size(), ex.warnings().toString());
    assertEquals(Severity.ERROR, findings.getFirst().severity());
  }

  @Test
  @DisplayName("STRICT: the unbounded store is reported when it is teed with sinks as well")
  void strictReportsTeedStore() {
    JCustosBootstrapException ex = assertThrows(JCustosBootstrapException.class,
        () -> new AuditOnlyBootstrap()
            .mode(JCustosBootstrapMode.STRICT)
            .audit(a -> a.storeBacked(new InMemoryAuditEventStore()).ringBuffer(32).logging())
            .install());

    assertEquals(1, findings(ex.warnings()).size(), ex.warnings().toString());
  }

  @Test
  @DisplayName("no finding: InMemoryAuditEventStore(1000) in PRODUCTION and STRICT")
  void boundedStoreIsNotReported() {
    for (JCustosBootstrapMode mode
        : List.of(JCustosBootstrapMode.PRODUCTION, JCustosBootstrapMode.STRICT)) {
      JCustosServiceResolver.resetAll();
      JCustosRuntime runtime = new AuditOnlyBootstrap()
          .mode(mode)
          .audit(a -> a.storeBacked(new InMemoryAuditEventStore(1000)))
          .install();
      assertTrue(findings(runtime.warnings()).isEmpty(), mode + ": " + runtime.warnings());
    }
  }

  @Test
  @DisplayName("no finding: another AuditEventStore implementation in STRICT")
  void otherStoreIsNotReported() {
    JCustosRuntime runtime = new AuditOnlyBootstrap()
        .mode(JCustosBootstrapMode.STRICT)
        .audit(a -> a.storeBacked(new ListAuditEventStore()))
        .install();
    assertTrue(findings(runtime.warnings()).isEmpty(), runtime.warnings().toString());
  }

  @Test
  @DisplayName("no finding: .ringBuffer(256).logging() in STRICT")
  void ringBufferIsNotReported() {
    // SL008: a ring buffer alone is reported as audit/volatile-only, so it comes with logging
    JCustosRuntime runtime = new AuditOnlyBootstrap()
        .mode(JCustosBootstrapMode.STRICT)
        .audit(a -> a.ringBuffer(256).logging())
        .install();
    assertTrue(findings(runtime.warnings()).isEmpty(), runtime.warnings().toString());
  }

  @Test
  @DisplayName("no finding: the unbounded store in DEVELOPMENT")
  void developmentIsNotReported() {
    JCustosRuntime runtime = new AuditOnlyBootstrap()
        .mode(JCustosBootstrapMode.DEVELOPMENT)
        .audit(a -> a.storeBacked(new InMemoryAuditEventStore()))
        .install();
    assertTrue(findings(runtime.warnings()).isEmpty(), runtime.warnings().toString());
    assertInstanceOf(StoreBackedJCustosAuditService.class,
        JCustosServiceResolver.findJCustosAuditService().orElseThrow());
  }

  private static List<JCustosBootstrapWarning> findings(List<JCustosBootstrapWarning> warnings) {
    return warnings.stream().filter(w -> CODE.equals(w.code())).toList();
  }

  /** Minimal adapter: audit wiring plus the STRICT error gate of the shipped adapters. */
  private static final class AuditOnlyBootstrap
      extends AbstractJCustosBootstrap<AuditOnlyBootstrap> {

    @Override
    public JCustosRuntime install() {
      List<RegisteredJCustosService> services = new ArrayList<>();
      List<JCustosBootstrapWarning> warnings = new ArrayList<>();
      applyAuditConfiguration(services, warnings);
      JCustosBootstrapMode mode = state.mode();
      if (mode == JCustosBootstrapMode.STRICT && warningsContainError(warnings)) {
        throw new JCustosBootstrapException(warnings);
      }
      return new JCustosRuntime(services, warnings, mode);
    }
  }

  /** A real, list-backed store that is not an {@code InMemoryAuditEventStore}. */
  private static final class ListAuditEventStore implements AuditEventStore {
    private final List<AuditEnvelope> envelopes = new ArrayList<>();

    @Override
    public synchronized AuditEnvelope append(TenantId tenant, AuditEvent event) {
      AuditEnvelope envelope = new AuditEnvelope("evt-" + (envelopes.size() + 1), tenant, event);
      envelopes.add(envelope);
      return envelope;
    }

    @Override
    public synchronized List<AuditEnvelope> query(TenantId tenant, AuditQuery query) {
      return List.copyOf(envelopes);
    }

    @Override
    public synchronized int purgeOlderThan(Instant cutoff) {
      int before = envelopes.size();
      envelopes.removeIf(e -> e.event().timestamp().isBefore(cutoff));
      return before - envelopes.size();
    }
  }
}
