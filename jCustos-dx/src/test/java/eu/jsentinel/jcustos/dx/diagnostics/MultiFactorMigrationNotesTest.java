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

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.EmailVerificationRejected;
import eu.jsentinel.jcustos.audit.EmergencyAccessIssued;
import eu.jsentinel.jcustos.audit.EmergencyAccessRedeemed;
import eu.jsentinel.jcustos.audit.EmergencyAccessRejected;
import eu.jsentinel.jcustos.audit.EnrolmentLinkIssued;
import eu.jsentinel.jcustos.audit.EnrolmentLinkRedeemed;
import eu.jsentinel.jcustos.audit.EnrolmentLinkRejected;
import eu.jsentinel.jcustos.audit.FederatedStepUpSubjectMismatch;
import eu.jsentinel.jcustos.audit.MultiFactorAuditEvent;
import eu.jsentinel.jcustos.audit.PasswordResetRejected;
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
import eu.jsentinel.jcustos.credential.CredentialType;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptType;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S13 (V00.86.00): the release notes of 00.86.00 carry the migration notes the concept review
 * asked for - G08 (new {@link AuditEvent} subtypes break exhaustive {@code switch} expressions),
 * G14 (new {@link CredentialChangeListener.Cause} values) and ER07-B (the point of no return of
 * the storage) - and name the known limits that ship with the release.
 *
 * <p>The names are taken from class literals and enum constants, so a renamed record or constant
 * fails the compilation of this test instead of leaving the notes with a name that no longer
 * exists. The sealed hierarchy is checked as well: a record of the 00.86.00 group that is no
 * longer permitted fails the test. Records added to the group by a later release are tolerated -
 * they belong into that release's notes and are not checked here.</p>
 */
@DisplayName("S13 — the 00.86.00 release notes name every breaking addition (G08, G14, ER07-B)")
class MultiFactorMigrationNotesTest {

  private static final Path NOTES = Path.of("RELEASE-NOTES-00.86.00.md");

  /** The 26 records of the multi-factor audit group as delivered by 00.86.00 (S2a). */
  private static final List<Class<?>> MULTI_FACTOR_RECORDS = List.of(
      SecurityKeyRegistered.class, SecurityKeyRegistrationRejected.class, SecurityKeyRemoved.class,
      SecurityKeySignInSucceeded.class, SecurityKeySignInFailed.class,
      SecondFactorFailedAfterPassword.class, SecurityKeySignCountRegressed.class,
      SecurityKeyRequirementAdded.class, SecurityKeyRequirementUnmet.class,
      StepUpSatisfied.class,
      RecoveryCodesGenerated.class, RecoveryCodeUsed.class, RecoveryCodeRejected.class,
      SecurityKeysReset.class,
      EnrolmentLinkIssued.class, EnrolmentLinkRedeemed.class, EnrolmentLinkRejected.class,
      EmergencyAccessIssued.class, EmergencyAccessRedeemed.class, EmergencyAccessRejected.class,
      TotpEnrolled.class, TotpEnrolmentRejected.class, TotpVerified.class, TotpRejected.class,
      TotpReset.class,
      FederatedStepUpSubjectMismatch.class);

  @Test
  @DisplayName("G08: the group and every one of its 26 records are named, and AuditEvent permits them")
  void auditAdditionsAreNamed() throws IOException {
    String notes = notes();
    assertEquals(26, MULTI_FACTOR_RECORDS.size());
    Set<Class<?>> permitted = Set.of(MultiFactorAuditEvent.class.getPermittedSubclasses());
    assertTrue(permitted.containsAll(MULTI_FACTOR_RECORDS),
        "MultiFactorAuditEvent no longer permits every record 00.86.00 delivered");
    Set<Class<?>> topLevel = Set.of(AuditEvent.class.getPermittedSubclasses());
    assertTrue(topLevel.contains(MultiFactorAuditEvent.class), "AuditEvent permits the group");
    assertTrue(topLevel.contains(EmailVerificationRejected.class),
        "AuditEvent permits EmailVerificationRejected");

    List<String> names = new ArrayList<>();
    names.add(MultiFactorAuditEvent.class.getSimpleName());
    names.add(EmailVerificationRejected.class.getSimpleName());
    MULTI_FACTOR_RECORDS.forEach(type -> names.add(type.getSimpleName()));
    assertEquals(List.of(), SecondFactorOperationsManualTest.missing(notes, names));
    assertTrue(notes.contains("case MultiFactorAuditEvent e"),
        "the notes show the switch case that covers the group");
  }

  @Test
  @DisplayName("G14 and the enums: every new constant an exhaustive switch needs is named")
  void enumAdditionsAreNamed() throws IOException {
    String notes = notes();
    List<String> constants = new ArrayList<>(names(
        CredentialChangeListener.Cause.SECURITY_KEYS_RESET,
        CredentialChangeListener.Cause.SECURITY_KEY_REMOVED,
        CredentialChangeListener.Cause.TOTP_RESET,
        CredentialType.WEBAUTHN, CredentialType.RECOVERY_CODE, CredentialType.EMERGENCY_PUK,
        AbuseAttemptType.WEBAUTHN_CEREMONY_START, AbuseAttemptType.WEBAUTHN_ASSERTION,
        AbuseAttemptType.WEBAUTHN_REGISTRATION, AbuseAttemptType.RECOVERY_CODE,
        AbuseAttemptType.TOTP_VERIFICATION));
    constants.add("PasswordResetRejected.Reason." + PasswordResetRejected.Reason.RETIRED.name());
    assertEquals(List.of(), SecondFactorOperationsManualTest.missing(notes, constants));
    assertTrue(notes.contains("(G08)") && notes.contains("(G14)"),
        "the notes refer to the review findings G08 and G14");
  }

  @Test
  @DisplayName("ER07-B.3 and T2: the points of no return ask for a backup first")
  void pointsOfNoReturnAreStated() throws IOException {
    String upgrading = section(notes(), "## Upgrading");
    String er07b = bullet(upgrading, "point of no return, ER07-B.3");
    assertTrue(er07b.contains("`singleUseTokenStore(...)`") && er07b.contains("`resetTokenStore()`"),
        "the ER07-B.3 bullet names both accessors: " + er07b);
    assertTrue(er07b.contains("backup") && er07b.contains("before the first use"),
        "the ER07-B.3 bullet asks for a backup before the first use: " + er07b);
    String further = bullet(upgrading, "further one-way steps");
    assertTrue(further.contains("first **activated TOTP credential**")
            && further.contains("rollback limit"),
        "the T2 rollback limit is stated: " + further);
  }

  @Test
  @DisplayName("the known limits S4b-D3 and disablePasswordSignIn are named")
  void knownLimitsAreNamed() throws IOException {
    String limits = section(notes(), "## Known limitations");
    assertTrue(limits.contains("S4b-D3") && limits.contains("10 000"),
        "the ceremony-store capacity limit (S4b-D3) is described");
    String notDone = section(notes(), "## What V00.86.00 does NOT do");
    assertTrue(notDone.contains("`disablePasswordSignIn`") && notDone.contains("not implemented"),
        "the open point of S4c is named");
  }

  private static List<String> names(Enum<?>... constants) {
    return Arrays.stream(constants).map(Enum::name).collect(Collectors.toList());
  }

  /** The text from {@code heading} to the next heading of the same level. */
  private static String section(String text, String heading) {
    int start = text.indexOf("\n" + heading + "\n");
    assertTrue(start >= 0, "missing section " + heading);
    int end = text.indexOf("\n## ", start + heading.length() + 1);
    return end < 0 ? text.substring(start) : text.substring(start, end);
  }

  /** The list item whose bold lead-in contains {@code marker}, up to the next item. */
  private static String bullet(String section, String marker) {
    for (String item : section.split("\n- ")) {
      if (item.startsWith("**") && item.substring(0, item.indexOf("**", 2) + 2).contains(marker)) {
        return item.replaceAll("\\s+", " ");
      }
    }
    throw new AssertionError("no bullet with the lead-in " + marker);
  }

  private static String notes() throws IOException {
    return Files.readString(RepositoryRoot.find().resolve(NOTES));
  }
}
