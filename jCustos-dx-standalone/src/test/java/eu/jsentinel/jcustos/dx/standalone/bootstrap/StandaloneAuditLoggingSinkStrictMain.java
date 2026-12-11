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
package eu.jsentinel.jcustos.dx.standalone.bootstrap;

import eu.jsentinel.jcustos.audit.InMemoryAuditEventStore;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptStore;
import eu.jsentinel.jcustos.bruteforce.StoreBackedLoginAttemptPolicy;
import eu.jsentinel.jcustos.dx.bootstrap.AuditBootstrap;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import java.util.stream.Collectors;

/**
 * SB67: entry point for {@link StandaloneAuditLoggingSinkStrictTest}. Installs the
 * shipped {@link StandaloneSecurity#bootstrap()} adapter in {@code STRICT} with a
 * hardened configuration and prints one
 * {@code CASE <name> started=<bool> findings=<code:severity,...>} line per case.
 * The parent runs it in a forked JVM, because slf4j-simple reads its levels once
 * per JVM, and in its own JVM with the default level.
 */
public final class StandaloneAuditLoggingSinkStrictMain {

  /** Code of the finding under test. */
  static final String CODE = "audit/logging-sink-disabled";

  private StandaloneAuditLoggingSinkStrictMain() { }

  public static void main(String[] args) {
    for (String line : runAll()) {
      System.out.println(line);
    }
  }

  /** @return one result line per case */
  static List<String> runAll() {
    List<String> lines = new ArrayList<>();
    lines.add(run("standalone-strict-logging", a -> a.logging()));
    lines.add(run("standalone-strict-logging-store",
        a -> a.logging().storeBacked(new InMemoryAuditEventStore(1000))));
    return lines;
  }

  private static String run(String name, Consumer<AuditBootstrap> audit) {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    try {
      List<JCustosBootstrapWarning> warnings;
      boolean started;
      try {
        warnings = StandaloneSecurity.bootstrap()
            .mode(JCustosBootstrapMode.STRICT)
            .denyByDefault(true)
            .authentication(FakeAuthenticationService.forType(String.class))
            .authorization(new FakeAuthorizationService<String>())
            .logout(new SubjectClearingLogoutService<>(SubjectStores.subjectStore(), String.class))
            .bruteForce(new StoreBackedLoginAttemptPolicy(new InMemoryLoginAttemptStore()))
            .audit(audit)
            .install()
            .warnings();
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
      SubjectStores.reset();
    }
  }
}
