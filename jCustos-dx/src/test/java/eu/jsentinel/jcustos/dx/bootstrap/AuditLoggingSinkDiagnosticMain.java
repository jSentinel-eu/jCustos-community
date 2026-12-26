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

import eu.jsentinel.jcustos.audit.DefaultCompositeAuditService;
import eu.jsentinel.jcustos.audit.InMemoryAuditEventStore;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.dx.internal.AbstractJCustosBootstrap;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;
import java.util.stream.Collectors;

/**
 * SB67: entry point for {@link AuditLoggingSinkDiagnosticTest}. Runs the audit
 * wiring of the bootstrap for a fixed set of cases and prints one
 * {@code CASE <name> started=<bool> findings=<code:severity,...>} line each.
 * The parent runs it in a forked JVM, because slf4j-simple reads its levels
 * once per JVM, and in its own JVM with the default level.
 */
public final class AuditLoggingSinkDiagnosticMain {

  /** Code of the finding under test. */
  static final String CODE = "audit/logging-sink-disabled";

  private AuditLoggingSinkDiagnosticMain() { }

  public static void main(String[] args) {
    for (String line : runAll()) {
      System.out.println(line);
    }
  }

  /** @return one result line per case */
  static List<String> runAll() {
    List<String> lines = new ArrayList<>();
    lines.add(run("strict-logging", () -> new AuditOnlyBootstrap()
        .mode(JCustosBootstrapMode.STRICT)
        .audit(a -> a.logging())));
    lines.add(run("production-logging", () -> new AuditOnlyBootstrap()
        .mode(JCustosBootstrapMode.PRODUCTION)
        .audit(a -> a.logging().ringBuffer(32))));
    lines.add(run("strict-logging-store", () -> new AuditOnlyBootstrap()
        .mode(JCustosBootstrapMode.STRICT)
        .audit(a -> a.logging().storeBacked(new InMemoryAuditEventStore(1000)))));
    // SL008: a ring buffer alone is audit/volatile-only, an ERROR in STRICT; PRODUCTION starts
    // and shows that without a logging sink there is no audit/logging-sink-disabled finding
    lines.add(run("production-ringbuffer-only", () -> new AuditOnlyBootstrap()
        .mode(JCustosBootstrapMode.PRODUCTION)
        .audit(a -> a.ringBuffer(32))));
    lines.add(run("strict-direct-default-composite", () -> new AuditOnlyBootstrap()
        .mode(JCustosBootstrapMode.STRICT)
        .audit(a -> a.securityAuditService(new DefaultCompositeAuditService()))));
    lines.add(run("strict-registered-default-composite", () -> {
      JCustosServiceResolver.setJCustosAuditService(new DefaultCompositeAuditService());
      return new AuditOnlyBootstrap().mode(JCustosBootstrapMode.STRICT);
    }));
    // .audit(...) with only .credentialEvents(...) keeps the registered service in effect
    lines.add(run("strict-registered-default-composite-credential-events", () -> {
      JCustosServiceResolver.setJCustosAuditService(new DefaultCompositeAuditService());
      return new AuditOnlyBootstrap()
          .mode(JCustosBootstrapMode.STRICT)
          .audit(a -> a.credentialEvents(true));
    }));
    lines.add(run("strict-registered-default-composite-credential-events-off", () -> {
      JCustosServiceResolver.setJCustosAuditService(new DefaultCompositeAuditService());
      return new AuditOnlyBootstrap()
          .mode(JCustosBootstrapMode.STRICT)
          .audit(a -> a.credentialEvents(false));
    }));
    return lines;
  }

  private static String run(String name, Supplier<AuditOnlyBootstrap> setup) {
    JCustosServiceResolver.resetAll();
    try {
      List<JCustosBootstrapWarning> warnings;
      boolean started;
      try {
        warnings = setup.get().install().warnings();
        started = true;
      } catch (JCustosBootstrapException ex) {
        warnings = ex.warnings();
        started = false;
      }
      String findings = warnings.stream()
          .filter(w -> CODE.equals(w.code()))
          .map(w -> w.code() + ":" + w.severity())
          .collect(Collectors.joining(","));
      return "CASE " + name + " started=" + started + " findings=" + findings;
    } finally {
      JCustosServiceResolver.resetAll();
    }
  }

  /** Minimal adapter: audit wiring plus the STRICT error gate of the shipped adapters. */
  static final class AuditOnlyBootstrap extends AbstractJCustosBootstrap<AuditOnlyBootstrap> {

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
}
