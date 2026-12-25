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
package eu.jsentinel.jcustos.dx.internal;

import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.EnumMap;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER47: the one table that turns a mode into a severity. The expected rows are written out
 * here, column by column, so a change to the table shows up as a failing row.
 */
@DisplayName("ER47 - GateClass: mode in, severity (or no finding) out")
class GateClassTest {

  /**
   * Columns: COMMUNITY_DEFAULTS, DEVELOPMENT, PRODUCTION, STRICT. E = ERROR, W = WARNING,
   * I = INFO, - = no finding.
   */
  static final Map<GateClass, String> EXPECTED = new EnumMap<>(Map.of(
      GateClass.FATAL, "EEEE",
      GateClass.BROKEN, "WWEE",
      GateClass.DEVELOPMENT_ONLY, "IIEE",
      GateClass.UNSAFE, "WWWE",
      GateClass.NOT_DURABLE, "IIWE",
      GateClass.PRODUCTION_RISK, "--WE",
      GateClass.PRODUCTION_ADVISORY, "--WW",
      GateClass.PRODUCTION_NOTICE, "IIWW",
      GateClass.ADVISORY, "WWWW",
      GateClass.NOTE, "IIII"));

  static Optional<Severity> expected(String row, JCustosBootstrapMode mode) {
    return switch (row.charAt(mode.ordinal())) {
      case 'E' -> Optional.of(Severity.ERROR);
      case 'W' -> Optional.of(Severity.WARNING);
      case 'I' -> Optional.of(Severity.INFO);
      case '-' -> Optional.empty();
      default -> throw new IllegalArgumentException(row);
    };
  }

  @Test
  @DisplayName("the columns of the expected table are the modes in declaration order")
  void columnsAreTheModes() {
    assertEquals(4, JCustosBootstrapMode.values().length,
        "a new mode needs a column in every table of this test");
    assertEquals(0, JCustosBootstrapMode.COMMUNITY_DEFAULTS.ordinal());
    assertEquals(1, JCustosBootstrapMode.DEVELOPMENT.ordinal());
    assertEquals(2, JCustosBootstrapMode.PRODUCTION.ordinal());
    assertEquals(3, JCustosBootstrapMode.STRICT.ordinal());
  }

  @Test
  @DisplayName("every class answers every mode as the table says")
  void everyClassMatchesTheTable() {
    assertEquals(GateClass.values().length, EXPECTED.size(), "every class has a row");
    for (GateClass gate : GateClass.values()) {
      for (JCustosBootstrapMode mode : JCustosBootstrapMode.values()) {
        Optional<Severity> want = expected(EXPECTED.get(gate), mode);
        assertEquals(want, gate.severityIn(mode), gate + " in " + mode);
        assertEquals(want.filter(Severity.ERROR::equals).isPresent(), gate.isErrorIn(mode),
            gate + " in " + mode);
      }
    }
  }

  @Test
  @DisplayName("a finding of a class carries the severity of the mode, or is not made")
  void warningCarriesTheSeverity() {
    Optional<JCustosBootstrapWarning> production = GateClass.PRODUCTION_RISK.warningIn(
        JCustosBootstrapMode.PRODUCTION, "test/code", "message", "fix");
    assertTrue(production.isPresent());
    assertEquals(new JCustosBootstrapWarning(Severity.WARNING, "test/code", "message", "fix"),
        production.get());
    assertTrue(GateClass.PRODUCTION_RISK.warningIn(JCustosBootstrapMode.DEVELOPMENT,
        "test/code", "message", "fix").isEmpty());
  }

  @Test
  @DisplayName("null arguments are refused")
  void nullsAreRefused() {
    assertThrows(NullPointerException.class, () -> GateClass.NOTE.severityIn(null));
    assertThrows(NullPointerException.class, () -> GateClass.NOTE.warningIn(
        JCustosBootstrapMode.STRICT, null, "message", "fix"));
    assertThrows(NullPointerException.class, () -> GateClass.NOTE.warningIn(
        JCustosBootstrapMode.STRICT, "test/code", null, "fix"));
    assertThrows(NullPointerException.class, () -> GateClass.NOTE.warningIn(
        JCustosBootstrapMode.STRICT, "test/code", "message", null));
  }
}
