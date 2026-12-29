/**
 * Copyright © 2018 Sven Ruppert (contact@sven-ruppert.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.starter.ui.action;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC175 (CWE-862): the DX decision table is where a developer looks up which API to use. Up to
 * 00.87.00 it recommended {@code SecuredUi.button(...).requiresPolicy(...)} for a
 * "policy-guarded" button, a builder that shapes only what the user sees and hands every click
 * to the listener unchecked. Privileged actions belong to {@code SecuredUi.action(...)}, which
 * checks the click when it arrives (JS-SEC-168). The documents are read from the source tree;
 * nothing is mocked.
 */
@DisplayName("SC175 - the decision table and the Vaadin skill route privileged clicks to SecuredUi.action")
class DecisionTableActionGuidanceTest {

  private static final String ACTION = "SecuredUi.action(";
  private static final String WHEN_TO_USE = "## When to use";

  private static String decisionTable;
  private static String skill;

  @BeforeAll
  static void readDocuments() throws IOException {
    Path repository = repositoryRoot();
    decisionTable = Files.readString(repository.resolve("docs/dx/decision-table.md"));
    skill = Files.readString(repository.resolve("docs/skills/claude/jcustos-vaadin/SKILL.md"));
  }

  @Test
  @DisplayName("the decision table names SecuredUi.action")
  void decisionTableNamesTheAction() {
    assertTrue(decisionTable.contains(ACTION));
  }

  @Test
  @DisplayName("every row about a privileged, action or policy-guarded control recommends SecuredUi.action")
  void privilegedRowsRecommendTheAction() {
    List<String> rows = tableRows();
    List<String> wrong = new ArrayList<>();
    int privileged = 0;
    for (String row : rows) {
      String[] cells = row.split("\\|");
      String situation = cells[1].toLowerCase(Locale.ROOT);
      String recommendation = cells[2];
      boolean aboutAClick = situation.contains("privileged") || situation.contains("action")
          || situation.contains("policy-guarded");
      if (aboutAClick && situation.contains("vaadin")) {
        privileged++;
        if (!recommendation.contains("SecuredUi.action")) {
          wrong.add(row);
        }
      }
    }
    assertTrue(privileged >= 1, "the table has a row for privileged Vaadin actions");
    assertEquals(List.of(), wrong);
  }

  @Test
  @DisplayName("no row recommends SecuredUi.button(...).requiresPolicy( as its only path")
  void noRowRecommendsTheButtonBuilderAlone() {
    for (String row : tableRows()) {
      String recommendation = row.split("\\|")[2];
      assertFalse(recommendation.contains("SecuredUi.button(...).requiresPolicy(")
          && !recommendation.contains("SecuredUi.action"), row);
    }
  }

  @Test
  @DisplayName("'When to use' points to the quick start and to PermissionGuard")
  void whenToUseExplainsTheClick() {
    int start = decisionTable.indexOf(WHEN_TO_USE);
    assertTrue(start >= 0);
    int end = decisionTable.indexOf("\n## ", start + WHEN_TO_USE.length());
    String section = decisionTable.substring(start, end < 0 ? decisionTable.length() : end);
    assertTrue(section.contains("5-minute-setup-vaadin.md"), section);
    assertTrue(section.contains("PermissionGuard"), section);
  }

  @Test
  @DisplayName("the jcustos-vaadin skill names SecuredUi.action")
  void skillNamesTheAction() {
    assertTrue(skill.contains(ACTION));
  }

  private static List<String> tableRows() {
    List<String> rows = new ArrayList<>();
    for (String line : decisionTable.lines().toList()) {
      if (line.startsWith("| ") && !line.startsWith("| Situation") && !line.startsWith("|---")) {
        rows.add(line);
      }
    }
    return rows;
  }

  private static Path repositoryRoot() throws IOException {
    for (Path dir = Path.of("").toAbsolutePath(); dir != null; dir = dir.getParent()) {
      if (Files.isRegularFile(dir.resolve("FEATURES.md"))
          && Files.isRegularFile(dir.resolve("docs/dx/decision-table.md"))) {
        return dir;
      }
    }
    throw new IOException("repository root with FEATURES.md and docs/dx/decision-table.md not found;"
        + " the test fails rather than being skipped, so a moved document cannot hide the check");
  }
}
