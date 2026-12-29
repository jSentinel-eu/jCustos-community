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
package eu.jsentinel.jcustos.dx.diagnostics;

import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC169 (CWE-613, CWE-1059): the playbook {@code account-takeover.md} is the operator's guide for
 * an account takeover. Since 00.86.00 an attacker can enrol security keys, passkeys, TOTP and
 * recovery codes with the stolen password, and neither a status change nor a password reset
 * removes them; the playbook has to name the step that does (3a) and its administration calls.
 * The causes of {@link CredentialChangeListener.Cause} are read by reflection: a new factor cause
 * fails this test until the playbook names the administration call that removes the factor.
 */
@DisplayName("SC169 — the account-takeover playbook removes what the attacker enrolled")
class AccountTakeoverPlaybookTest {

  private static final Path PLAYBOOK =
      Path.of("docs", "security", "credentials", "playbooks", "account-takeover.md");

  /** The causes of a removed factor and the administration call the playbook names for it. */
  private static final Map<CredentialChangeListener.Cause, String> FACTOR_CAUSES = Map.of(
      CredentialChangeListener.Cause.SECURITY_KEYS_RESET, "resetKeys",
      CredentialChangeListener.Cause.SECURITY_KEY_REMOVED, "removeKey",
      CredentialChangeListener.Cause.TOTP_RESET, "TotpAdministration.reset");

  /** The causes that concern the password or the account status, not a second factor. */
  private static final Set<CredentialChangeListener.Cause> OTHER_CAUSES = EnumSet.of(
      CredentialChangeListener.Cause.PASSWORD_CHANGED,
      CredentialChangeListener.Cause.PASSWORD_RESET,
      CredentialChangeListener.Cause.ACCOUNT_DISABLED,
      CredentialChangeListener.Cause.ACCOUNT_LOCKED,
      CredentialChangeListener.Cause.ACCOUNT_COMPROMISED);

  @Test
  @DisplayName("step 3a names the reset of keys, TOTP, recovery codes, API keys and grants")
  void step3a_namesEveryRemoval() throws IOException {
    String step = section(playbook(), "### 3a.", "### 4.");
    for (String call : List.of("resetKeys", "TotpAdministration.reset", "retireAll",
        "ApiKeyStore", "revokeGrantsOf")) {
      assertTrue(step.contains(call), "step 3a does not name " + call);
    }
  }

  @Test
  @DisplayName("step 4 restores the account only after step 3a")
  void step4_followsStep3a() throws IOException {
    String step = section(playbook(), "### 4.", "## Rollback boundary");
    assertTrue(step.contains("Only after step 3a"), "step 4 does not wait for step 3a");
    assertTrue(step.contains("RecoveryCodeService.regenerate"),
        "step 4 does not tell the owner to generate new recovery codes");
  }

  @Test
  @DisplayName("the checklist has an item for keys, TOTP, recovery codes, API keys and grants")
  void checklist_coversEveryFactor() throws IOException {
    String checklist = section(playbook(), "## Operator checklist", "## What the framework");
    for (String item : List.of("Security keys and passkeys reset", "TOTP reset",
        "Recovery codes retired", "API keys", "grants", "`ACTIVE` only after these steps")) {
      assertTrue(checklist.contains(item), "the checklist has no item '" + item + "'");
    }
  }

  @Test
  @DisplayName("'what the framework does not do' names passkeys and API keys")
  void limits_namePasskeysAndApiKeys() throws IOException {
    String limits = section(playbook(), "## What the framework does not do", null);
    assertTrue(limits.contains("passkeys"));
    assertTrue(limits.contains("API keys"));
  }

  @Test
  @DisplayName("the status line is no longer a draft")
  void statusLine_isNoDraft() throws IOException {
    String status = playbook().lines().filter(line -> line.startsWith("Status:"))
        .findFirst().orElse("");
    assertFalse(status.isEmpty(), "the playbook has no status line");
    assertFalse(status.contains("draft"), status);
  }

  @Test
  @DisplayName("every factor cause of CredentialChangeListener.Cause has its call in the playbook")
  void everyFactorCause_hasItsAdministrationCall() throws IOException {
    String playbook = playbook();
    List<String> unclassified = new ArrayList<>();
    List<String> missing = new ArrayList<>();
    for (CredentialChangeListener.Cause cause : CredentialChangeListener.Cause.values()) {
      if (OTHER_CAUSES.contains(cause)) {
        continue;
      }
      String call = FACTOR_CAUSES.get(cause);
      if (call == null) {
        unclassified.add(cause.name());
      } else if (!playbook.contains(call)) {
        missing.add(cause.name() + " -> " + call);
      }
    }
    assertEquals(List.of(), unclassified, "new causes: add the factor and its removal to step 3a "
        + "of the playbook and to FACTOR_CAUSES, or to OTHER_CAUSES");
    assertEquals(List.of(), missing, "the playbook does not name the administration call");
  }

  private static String section(String text, String from, String to) {
    int start = text.indexOf(from);
    assertTrue(start >= 0, "the playbook has no section '" + from + "'");
    int end = to == null ? -1 : text.indexOf(to, start + from.length());
    assertTrue(to == null || end > start, "the playbook has no section '" + to + "' after '"
        + from + "'");
    return text.substring(start, end < 0 ? text.length() : end);
  }

  private static String playbook() throws IOException {
    return Files.readString(RepositoryRoot.find().resolve(PLAYBOOK));
  }
}
