/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 */
package eu.jsentinel.jcustos.audit;

import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.totp.TotpAlgorithm;
import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;
import eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.lang.reflect.RecordComponent;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;

import static eu.jsentinel.jcustos.audit.MultiFactorAuditSamples.AAGUID;
import static eu.jsentinel.jcustos.audit.MultiFactorAuditSamples.KEY_REF;
import static eu.jsentinel.jcustos.audit.MultiFactorAuditSamples.LATER;
import static eu.jsentinel.jcustos.audit.MultiFactorAuditSamples.T0;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Validation, normalisation and field order of every {@link MultiFactorAuditEvent}
 * record (S2a). Generated from the same specification as the records; no mocks.
 */
@DisplayName("MultiFactorAuditEvent records")
class MultiFactorAuditRecordsTest {

  @TestFactory
  @DisplayName("every record refuses invalid components")
  Stream<DynamicTest> refusesInvalidComponents() {
    List<DynamicTest> tests = new ArrayList<>();
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistered.timestamp null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeyRegistered(null, "alice", KEY_REF, AAGUID, "packed", AttestationTrust.TRUSTED_ANCHOR, true, " Nitrokey 3 ", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistered.subjectId null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeyRegistered(T0, null, KEY_REF, AAGUID, "packed", AttestationTrust.TRUSTED_ANCHOR, true, " Nitrokey 3 ", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistered.subjectId blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeyRegistered(T0, " ", KEY_REF, AAGUID, "packed", AttestationTrust.TRUSTED_ANCHOR, true, " Nitrokey 3 ", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistered.keyRef null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeyRegistered(T0, "alice", null, AAGUID, "packed", AttestationTrust.TRUSTED_ANCHOR, true, " Nitrokey 3 ", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistered.keyRef raw id",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeyRegistered(T0, "alice", "credential-id-raw", AAGUID, "packed", AttestationTrust.TRUSTED_ANCHOR, true, " Nitrokey 3 ", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistered.attestationFormat not a token",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeyRegistered(T0, "alice", KEY_REF, AAGUID, "packed format", AttestationTrust.TRUSTED_ANCHOR, true, " Nitrokey 3 ", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistered.attestationTrust null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeyRegistered(T0, "alice", KEY_REF, AAGUID, "packed", null, true, " Nitrokey 3 ", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistered.label too long",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeyRegistered(T0, "alice", KEY_REF, AAGUID, "packed", AttestationTrust.TRUSTED_ANCHOR, true, "k".repeat(65), "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistrationRejected.timestamp null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeyRegistrationRejected(null, "alice", "webauthn/signature-invalid", AAGUID, "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistrationRejected.subjectId null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeyRegistrationRejected(T0, null, "webauthn/signature-invalid", AAGUID, "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistrationRejected.subjectId blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeyRegistrationRejected(T0, " ", "webauthn/signature-invalid", AAGUID, "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistrationRejected.failureCode null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeyRegistrationRejected(T0, "alice", null, AAGUID, "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistrationRejected.failureCode free text",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeyRegistrationRejected(T0, "alice", "signature did not verify", AAGUID, "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistrationRejected.failureCode too long",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeyRegistrationRejected(T0, "alice", "webauthn/" + "a".repeat(60), AAGUID, "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistrationRejected.refusals zero",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeyRegistrationRejected(T0, "alice", "webauthn/signature-invalid", AAGUID, "sid-1", 0))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRemoved.timestamp null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeyRemoved(null, "alice", KEY_REF, "actor-1", "reason-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRemoved.subjectId null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeyRemoved(T0, null, KEY_REF, "actor-1", "reason-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRemoved.subjectId blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeyRemoved(T0, " ", KEY_REF, "actor-1", "reason-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRemoved.keyRef null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeyRemoved(T0, "alice", null, "actor-1", "reason-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRemoved.keyRef raw id",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeyRemoved(T0, "alice", "credential-id-raw", "actor-1", "reason-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRemoved.actor null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeyRemoved(T0, "alice", KEY_REF, null, "reason-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRemoved.actor blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeyRemoved(T0, "alice", KEY_REF, " ", "reason-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInSucceeded.timestamp null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeySignInSucceeded(null, "alice", KEY_REF, ProofUse.STEP_UP, true, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInSucceeded.subjectId null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeySignInSucceeded(T0, null, KEY_REF, ProofUse.STEP_UP, true, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInSucceeded.subjectId blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeySignInSucceeded(T0, " ", KEY_REF, ProofUse.STEP_UP, true, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInSucceeded.keyRef null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeySignInSucceeded(T0, "alice", null, ProofUse.STEP_UP, true, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInSucceeded.keyRef raw id",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeySignInSucceeded(T0, "alice", "credential-id-raw", ProofUse.STEP_UP, true, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInSucceeded.use null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeySignInSucceeded(T0, "alice", KEY_REF, null, true, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInFailed.timestamp null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeySignInFailed(null, "alice", KEY_REF, ProofUse.STEP_UP, "webauthn/signature-invalid", "clientAddress-1", "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInFailed.keyRef raw id",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeySignInFailed(T0, "alice", "credential-id-raw", ProofUse.STEP_UP, "webauthn/signature-invalid", "clientAddress-1", "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInFailed.use null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeySignInFailed(T0, "alice", KEY_REF, null, "webauthn/signature-invalid", "clientAddress-1", "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInFailed.failureCode null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeySignInFailed(T0, "alice", KEY_REF, ProofUse.STEP_UP, null, "clientAddress-1", "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInFailed.failureCode free text",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeySignInFailed(T0, "alice", KEY_REF, ProofUse.STEP_UP, "signature did not verify", "clientAddress-1", "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInFailed.failureCode too long",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeySignInFailed(T0, "alice", KEY_REF, ProofUse.STEP_UP, "webauthn/" + "a".repeat(60), "clientAddress-1", "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInFailed.refusals zero",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeySignInFailed(T0, "alice", KEY_REF, ProofUse.STEP_UP, "webauthn/signature-invalid", "clientAddress-1", "sid-1", 0))));
    tests.add(DynamicTest.dynamicTest("SecondFactorFailedAfterPassword.timestamp null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecondFactorFailedAfterPassword(null, "alice", ProofMethod.TOTP, "webauthn/signature-invalid", "clientAddress-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecondFactorFailedAfterPassword.subjectId null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecondFactorFailedAfterPassword(T0, null, ProofMethod.TOTP, "webauthn/signature-invalid", "clientAddress-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecondFactorFailedAfterPassword.subjectId blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecondFactorFailedAfterPassword(T0, " ", ProofMethod.TOTP, "webauthn/signature-invalid", "clientAddress-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecondFactorFailedAfterPassword.factor null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecondFactorFailedAfterPassword(T0, "alice", null, "webauthn/signature-invalid", "clientAddress-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecondFactorFailedAfterPassword.factor password",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecondFactorFailedAfterPassword(T0, "alice", ProofMethod.PASSWORD, "webauthn/signature-invalid", "clientAddress-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecondFactorFailedAfterPassword.factor federated",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecondFactorFailedAfterPassword(T0, "alice", ProofMethod.FEDERATED, "webauthn/signature-invalid", "clientAddress-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecondFactorFailedAfterPassword.factor enrolment link",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecondFactorFailedAfterPassword(T0, "alice", ProofMethod.ENROLMENT_LINK, "webauthn/signature-invalid", "clientAddress-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecondFactorFailedAfterPassword.failureCode null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecondFactorFailedAfterPassword(T0, "alice", ProofMethod.TOTP, null, "clientAddress-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecondFactorFailedAfterPassword.failureCode free text",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecondFactorFailedAfterPassword(T0, "alice", ProofMethod.TOTP, "signature did not verify", "clientAddress-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecondFactorFailedAfterPassword.failureCode too long",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecondFactorFailedAfterPassword(T0, "alice", ProofMethod.TOTP, "webauthn/" + "a".repeat(60), "clientAddress-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignCountRegressed.timestamp null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeySignCountRegressed(null, "alice", KEY_REF, 5L, 5L, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignCountRegressed.subjectId null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeySignCountRegressed(T0, null, KEY_REF, 5L, 5L, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignCountRegressed.subjectId blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeySignCountRegressed(T0, " ", KEY_REF, 5L, 5L, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignCountRegressed.keyRef null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeySignCountRegressed(T0, "alice", null, 5L, 5L, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignCountRegressed.keyRef raw id",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeySignCountRegressed(T0, "alice", "credential-id-raw", 5L, 5L, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignCountRegressed.storedCount below minimum",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeySignCountRegressed(T0, "alice", KEY_REF, 0L, 5L, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignCountRegressed.presentedCount below minimum",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeySignCountRegressed(T0, "alice", KEY_REF, 5L, -1L, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignCountRegressed higher counter",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeySignCountRegressed(T0, "alice", KEY_REF, 5L, 6L, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRequirementAdded.timestamp null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeyRequirementAdded(null, "alice", "role-1", LATER, "assignedBy-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRequirementAdded.subjectId null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeyRequirementAdded(T0, null, "role-1", LATER, "assignedBy-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRequirementAdded.subjectId blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeyRequirementAdded(T0, " ", "role-1", LATER, "assignedBy-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRequirementAdded.role null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeyRequirementAdded(T0, "alice", null, LATER, "assignedBy-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRequirementAdded.role blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeyRequirementAdded(T0, "alice", " ", LATER, "assignedBy-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRequirementUnmet.timestamp null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeyRequirementUnmet(null, "alice", "role-1", SecurityKeyRequirementUnmet.Reason.values()[SecurityKeyRequirementUnmet.Reason.values().length - 1], "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRequirementUnmet.subjectId null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeyRequirementUnmet(T0, null, "role-1", SecurityKeyRequirementUnmet.Reason.values()[SecurityKeyRequirementUnmet.Reason.values().length - 1], "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRequirementUnmet.subjectId blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeyRequirementUnmet(T0, " ", "role-1", SecurityKeyRequirementUnmet.Reason.values()[SecurityKeyRequirementUnmet.Reason.values().length - 1], "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRequirementUnmet.reason null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeyRequirementUnmet(T0, "alice", "role-1", null, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("StepUpSatisfied.timestamp null",
        () -> assertThrows(NullPointerException.class,
            () -> new StepUpSatisfied(null, "alice", "route-1", "method-1", ProofMethod.SECURITY_KEY, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("StepUpSatisfied.subjectId null",
        () -> assertThrows(NullPointerException.class,
            () -> new StepUpSatisfied(T0, null, "route-1", "method-1", ProofMethod.SECURITY_KEY, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("StepUpSatisfied.subjectId blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new StepUpSatisfied(T0, " ", "route-1", "method-1", ProofMethod.SECURITY_KEY, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("StepUpSatisfied.method null",
        () -> assertThrows(NullPointerException.class,
            () -> new StepUpSatisfied(T0, "alice", "route-1", null, ProofMethod.SECURITY_KEY, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("StepUpSatisfied.method blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new StepUpSatisfied(T0, "alice", "route-1", " ", ProofMethod.SECURITY_KEY, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("StepUpSatisfied.proof null",
        () -> assertThrows(NullPointerException.class,
            () -> new StepUpSatisfied(T0, "alice", "route-1", "method-1", null, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("RecoveryCodesGenerated.timestamp null",
        () -> assertThrows(NullPointerException.class,
            () -> new RecoveryCodesGenerated(null, "alice", 3, 3L, "actor-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("RecoveryCodesGenerated.subjectId null",
        () -> assertThrows(NullPointerException.class,
            () -> new RecoveryCodesGenerated(T0, null, 3, 3L, "actor-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("RecoveryCodesGenerated.subjectId blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new RecoveryCodesGenerated(T0, " ", 3, 3L, "actor-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("RecoveryCodesGenerated.count below minimum",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new RecoveryCodesGenerated(T0, "alice", 0, 3L, "actor-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("RecoveryCodesGenerated.generation below minimum",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new RecoveryCodesGenerated(T0, "alice", 3, 0L, "actor-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("RecoveryCodeUsed.timestamp null",
        () -> assertThrows(NullPointerException.class,
            () -> new RecoveryCodeUsed(null, "alice", 3L, 2, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("RecoveryCodeUsed.subjectId null",
        () -> assertThrows(NullPointerException.class,
            () -> new RecoveryCodeUsed(T0, null, 3L, 2, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("RecoveryCodeUsed.subjectId blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new RecoveryCodeUsed(T0, " ", 3L, 2, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("RecoveryCodeUsed.generation below minimum",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new RecoveryCodeUsed(T0, "alice", 0L, 2, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("RecoveryCodeUsed.remaining below minimum",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new RecoveryCodeUsed(T0, "alice", 3L, -1, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("RecoveryCodeRejected.timestamp null",
        () -> assertThrows(NullPointerException.class,
            () -> new RecoveryCodeRejected(null, "alice", RecoveryCodeRejected.Reason.values()[RecoveryCodeRejected.Reason.values().length - 1], "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("RecoveryCodeRejected.reason null",
        () -> assertThrows(NullPointerException.class,
            () -> new RecoveryCodeRejected(T0, "alice", null, "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("RecoveryCodeRejected.refusals zero",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new RecoveryCodeRejected(T0, "alice", RecoveryCodeRejected.Reason.values()[RecoveryCodeRejected.Reason.values().length - 1], "sid-1", 0))));
    tests.add(DynamicTest.dynamicTest("SecurityKeysReset.timestamp null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeysReset(null, "alice", "actor-1", "approver-1", "reason-1", 2, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeysReset.subjectId null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeysReset(T0, null, "actor-1", "approver-1", "reason-1", 2, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeysReset.subjectId blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeysReset(T0, " ", "actor-1", "approver-1", "reason-1", 2, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeysReset.actor null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeysReset(T0, "alice", null, "approver-1", "reason-1", 2, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeysReset.actor blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeysReset(T0, "alice", " ", "approver-1", "reason-1", 2, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeysReset.reason null",
        () -> assertThrows(NullPointerException.class,
            () -> new SecurityKeysReset(T0, "alice", "actor-1", "approver-1", null, 2, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeysReset.reason blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeysReset(T0, "alice", "actor-1", "approver-1", " ", 2, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeysReset.revokedKeys below minimum",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new SecurityKeysReset(T0, "alice", "actor-1", "approver-1", "reason-1", -1, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkIssued.timestamp null",
        () -> assertThrows(NullPointerException.class,
            () -> new EnrolmentLinkIssued(null, "alice", EnrolmentLinkPurpose.EMERGENCY, "selector-1", LATER, "actor-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkIssued.subjectId null",
        () -> assertThrows(NullPointerException.class,
            () -> new EnrolmentLinkIssued(T0, null, EnrolmentLinkPurpose.EMERGENCY, "selector-1", LATER, "actor-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkIssued.subjectId blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new EnrolmentLinkIssued(T0, " ", EnrolmentLinkPurpose.EMERGENCY, "selector-1", LATER, "actor-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkIssued.purpose null",
        () -> assertThrows(NullPointerException.class,
            () -> new EnrolmentLinkIssued(T0, "alice", null, "selector-1", LATER, "actor-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkIssued.selector null",
        () -> assertThrows(NullPointerException.class,
            () -> new EnrolmentLinkIssued(T0, "alice", EnrolmentLinkPurpose.EMERGENCY, null, LATER, "actor-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkIssued.selector blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new EnrolmentLinkIssued(T0, "alice", EnrolmentLinkPurpose.EMERGENCY, " ", LATER, "actor-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkIssued.expiresAt null",
        () -> assertThrows(NullPointerException.class,
            () -> new EnrolmentLinkIssued(T0, "alice", EnrolmentLinkPurpose.EMERGENCY, "selector-1", null, "actor-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkRedeemed.timestamp null",
        () -> assertThrows(NullPointerException.class,
            () -> new EnrolmentLinkRedeemed(null, "alice", EnrolmentLinkPurpose.EMERGENCY, "selector-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkRedeemed.subjectId null",
        () -> assertThrows(NullPointerException.class,
            () -> new EnrolmentLinkRedeemed(T0, null, EnrolmentLinkPurpose.EMERGENCY, "selector-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkRedeemed.subjectId blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new EnrolmentLinkRedeemed(T0, " ", EnrolmentLinkPurpose.EMERGENCY, "selector-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkRedeemed.purpose null",
        () -> assertThrows(NullPointerException.class,
            () -> new EnrolmentLinkRedeemed(T0, "alice", null, "selector-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkRedeemed.selector null",
        () -> assertThrows(NullPointerException.class,
            () -> new EnrolmentLinkRedeemed(T0, "alice", EnrolmentLinkPurpose.EMERGENCY, null, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkRedeemed.selector blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new EnrolmentLinkRedeemed(T0, "alice", EnrolmentLinkPurpose.EMERGENCY, " ", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkRejected.timestamp null",
        () -> assertThrows(NullPointerException.class,
            () -> new EnrolmentLinkRejected(null, "alice", "selector-1", EnrolmentLinkRejected.Reason.values()[EnrolmentLinkRejected.Reason.values().length - 1], "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkRejected.reason null",
        () -> assertThrows(NullPointerException.class,
            () -> new EnrolmentLinkRejected(T0, "alice", "selector-1", null, "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkRejected.refusals zero",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new EnrolmentLinkRejected(T0, "alice", "selector-1", EnrolmentLinkRejected.Reason.values()[EnrolmentLinkRejected.Reason.values().length - 1], "sid-1", 0))));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessIssued.timestamp null",
        () -> assertThrows(NullPointerException.class,
            () -> new EmergencyAccessIssued(null, "alice", "selector-1", LATER, "host-1"))));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessIssued.subjectId null",
        () -> assertThrows(NullPointerException.class,
            () -> new EmergencyAccessIssued(T0, null, "selector-1", LATER, "host-1"))));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessIssued.subjectId blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new EmergencyAccessIssued(T0, " ", "selector-1", LATER, "host-1"))));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessIssued.selector null",
        () -> assertThrows(NullPointerException.class,
            () -> new EmergencyAccessIssued(T0, "alice", null, LATER, "host-1"))));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessIssued.selector blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new EmergencyAccessIssued(T0, "alice", " ", LATER, "host-1"))));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessIssued.expiresAt null",
        () -> assertThrows(NullPointerException.class,
            () -> new EmergencyAccessIssued(T0, "alice", "selector-1", null, "host-1"))));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessRedeemed.timestamp null",
        () -> assertThrows(NullPointerException.class,
            () -> new EmergencyAccessRedeemed(null, "alice", "selector-1", 2, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessRedeemed.subjectId null",
        () -> assertThrows(NullPointerException.class,
            () -> new EmergencyAccessRedeemed(T0, null, "selector-1", 2, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessRedeemed.subjectId blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new EmergencyAccessRedeemed(T0, " ", "selector-1", 2, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessRedeemed.selector null",
        () -> assertThrows(NullPointerException.class,
            () -> new EmergencyAccessRedeemed(T0, "alice", null, 2, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessRedeemed.selector blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new EmergencyAccessRedeemed(T0, "alice", " ", 2, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessRedeemed.revokedKeys below minimum",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new EmergencyAccessRedeemed(T0, "alice", "selector-1", -1, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessRejected.timestamp null",
        () -> assertThrows(NullPointerException.class,
            () -> new EmergencyAccessRejected(null, "alice", EmergencyAccessRejected.Reason.values()[EmergencyAccessRejected.Reason.values().length - 1], "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessRejected.reason null",
        () -> assertThrows(NullPointerException.class,
            () -> new EmergencyAccessRejected(T0, "alice", null, "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessRejected.refusals zero",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new EmergencyAccessRejected(T0, "alice", EmergencyAccessRejected.Reason.values()[EmergencyAccessRejected.Reason.values().length - 1], "sid-1", 0))));
    tests.add(DynamicTest.dynamicTest("TotpEnrolled.timestamp null",
        () -> assertThrows(NullPointerException.class,
            () -> new TotpEnrolled(null, "alice", TotpAlgorithm.SHA256, 8, true, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("TotpEnrolled.subjectId null",
        () -> assertThrows(NullPointerException.class,
            () -> new TotpEnrolled(T0, null, TotpAlgorithm.SHA256, 8, true, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("TotpEnrolled.subjectId blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new TotpEnrolled(T0, " ", TotpAlgorithm.SHA256, 8, true, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("TotpEnrolled.algorithm null",
        () -> assertThrows(NullPointerException.class,
            () -> new TotpEnrolled(T0, "alice", null, 8, true, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("TotpEnrolled.digits below minimum",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new TotpEnrolled(T0, "alice", TotpAlgorithm.SHA256, 5, true, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("TotpEnrolmentRejected.timestamp null",
        () -> assertThrows(NullPointerException.class,
            () -> new TotpEnrolmentRejected(null, "alice", TotpEnrolmentRejected.Reason.values()[TotpEnrolmentRejected.Reason.values().length - 1], "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("TotpEnrolmentRejected.subjectId null",
        () -> assertThrows(NullPointerException.class,
            () -> new TotpEnrolmentRejected(T0, null, TotpEnrolmentRejected.Reason.values()[TotpEnrolmentRejected.Reason.values().length - 1], "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("TotpEnrolmentRejected.subjectId blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new TotpEnrolmentRejected(T0, " ", TotpEnrolmentRejected.Reason.values()[TotpEnrolmentRejected.Reason.values().length - 1], "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("TotpEnrolmentRejected.reason null",
        () -> assertThrows(NullPointerException.class,
            () -> new TotpEnrolmentRejected(T0, "alice", null, "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("TotpEnrolmentRejected.refusals zero",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new TotpEnrolmentRejected(T0, "alice", TotpEnrolmentRejected.Reason.values()[TotpEnrolmentRejected.Reason.values().length - 1], "sid-1", 0))));
    tests.add(DynamicTest.dynamicTest("TotpVerified.timestamp null",
        () -> assertThrows(NullPointerException.class,
            () -> new TotpVerified(null, "alice", ProofUse.STEP_UP, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("TotpVerified.subjectId null",
        () -> assertThrows(NullPointerException.class,
            () -> new TotpVerified(T0, null, ProofUse.STEP_UP, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("TotpVerified.subjectId blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new TotpVerified(T0, " ", ProofUse.STEP_UP, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("TotpVerified.use null",
        () -> assertThrows(NullPointerException.class,
            () -> new TotpVerified(T0, "alice", null, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("TotpVerified.use passwordless",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new TotpVerified(T0, "alice", ProofUse.PASSWORDLESS, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("TotpRejected.timestamp null",
        () -> assertThrows(NullPointerException.class,
            () -> new TotpRejected(null, "alice", ProofUse.STEP_UP, TotpRejected.Reason.values()[TotpRejected.Reason.values().length - 1], "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("TotpRejected.subjectId null",
        () -> assertThrows(NullPointerException.class,
            () -> new TotpRejected(T0, null, ProofUse.STEP_UP, TotpRejected.Reason.values()[TotpRejected.Reason.values().length - 1], "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("TotpRejected.subjectId blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new TotpRejected(T0, " ", ProofUse.STEP_UP, TotpRejected.Reason.values()[TotpRejected.Reason.values().length - 1], "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("TotpRejected.use null",
        () -> assertThrows(NullPointerException.class,
            () -> new TotpRejected(T0, "alice", null, TotpRejected.Reason.values()[TotpRejected.Reason.values().length - 1], "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("TotpRejected.use passwordless",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new TotpRejected(T0, "alice", ProofUse.PASSWORDLESS, TotpRejected.Reason.values()[TotpRejected.Reason.values().length - 1], "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("TotpRejected.reason null",
        () -> assertThrows(NullPointerException.class,
            () -> new TotpRejected(T0, "alice", ProofUse.STEP_UP, null, "sid-1", 3))));
    tests.add(DynamicTest.dynamicTest("TotpRejected.refusals zero",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new TotpRejected(T0, "alice", ProofUse.STEP_UP, TotpRejected.Reason.values()[TotpRejected.Reason.values().length - 1], "sid-1", 0))));
    tests.add(DynamicTest.dynamicTest("TotpReset.timestamp null",
        () -> assertThrows(NullPointerException.class,
            () -> new TotpReset(null, "alice", "actor-1", "reason-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("TotpReset.subjectId null",
        () -> assertThrows(NullPointerException.class,
            () -> new TotpReset(T0, null, "actor-1", "reason-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("TotpReset.subjectId blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new TotpReset(T0, " ", "actor-1", "reason-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("TotpReset.actor null",
        () -> assertThrows(NullPointerException.class,
            () -> new TotpReset(T0, "alice", null, "reason-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("TotpReset.actor blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new TotpReset(T0, "alice", " ", "reason-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("TotpReset.reason null",
        () -> assertThrows(NullPointerException.class,
            () -> new TotpReset(T0, "alice", "actor-1", null, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("TotpReset.reason blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new TotpReset(T0, "alice", "actor-1", " ", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("FederatedStepUpSubjectMismatch.timestamp null",
        () -> assertThrows(NullPointerException.class,
            () -> new FederatedStepUpSubjectMismatch(null, "alice", "issuer-1", "presentedIssuer-1", "expectedSubject-1", "presentedSubject-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("FederatedStepUpSubjectMismatch.issuer null",
        () -> assertThrows(NullPointerException.class,
            () -> new FederatedStepUpSubjectMismatch(T0, "alice", null, "presentedIssuer-1", "expectedSubject-1", "presentedSubject-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("FederatedStepUpSubjectMismatch.issuer blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new FederatedStepUpSubjectMismatch(T0, "alice", " ", "presentedIssuer-1", "expectedSubject-1", "presentedSubject-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("FederatedStepUpSubjectMismatch.expectedSubject null",
        () -> assertThrows(NullPointerException.class,
            () -> new FederatedStepUpSubjectMismatch(T0, "alice", "issuer-1", "presentedIssuer-1", null, "presentedSubject-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("FederatedStepUpSubjectMismatch.expectedSubject blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new FederatedStepUpSubjectMismatch(T0, "alice", "issuer-1", "presentedIssuer-1", " ", "presentedSubject-1", "sid-1"))));
    tests.add(DynamicTest.dynamicTest("FederatedStepUpSubjectMismatch.presentedSubject null",
        () -> assertThrows(NullPointerException.class,
            () -> new FederatedStepUpSubjectMismatch(T0, "alice", "issuer-1", "presentedIssuer-1", "expectedSubject-1", null, "sid-1"))));
    tests.add(DynamicTest.dynamicTest("FederatedStepUpSubjectMismatch.presentedSubject blank",
        () -> assertThrows(IllegalArgumentException.class,
            () -> new FederatedStepUpSubjectMismatch(T0, "alice", "issuer-1", "presentedIssuer-1", "expectedSubject-1", " ", "sid-1"))));
    return tests.stream();
  }

  @TestFactory
  @DisplayName("blank optional components become absent")
  Stream<DynamicTest> blankOptionalsBecomeAbsent() {
    List<DynamicTest> tests = new ArrayList<>();
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistered.aaguid null",
        () -> assertFalse(new SecurityKeyRegistered(T0, "alice", KEY_REF, null, "packed", AttestationTrust.TRUSTED_ANCHOR, true, " Nitrokey 3 ", "sid-1")
            .auditFields().containsKey("aaguid"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistered.attestationFormat blank",
        () -> assertNull(new SecurityKeyRegistered(T0, "alice", KEY_REF, AAGUID, " ", AttestationTrust.TRUSTED_ANCHOR, true, " Nitrokey 3 ", "sid-1").attestationFormat())));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistered.attestationFormat null",
        () -> assertNull(new SecurityKeyRegistered(T0, "alice", KEY_REF, AAGUID, null, AttestationTrust.TRUSTED_ANCHOR, true, " Nitrokey 3 ", "sid-1").attestationFormat())));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistered.attestationFormat absent from fields",
        () -> assertFalse(new SecurityKeyRegistered(T0, "alice", KEY_REF, AAGUID, null, AttestationTrust.TRUSTED_ANCHOR, true, " Nitrokey 3 ", "sid-1")
            .auditFields().containsKey("attestationFormat"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistered.label blank",
        () -> assertNull(new SecurityKeyRegistered(T0, "alice", KEY_REF, AAGUID, "packed", AttestationTrust.TRUSTED_ANCHOR, true, " ", "sid-1").label())));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistered.label null",
        () -> assertNull(new SecurityKeyRegistered(T0, "alice", KEY_REF, AAGUID, "packed", AttestationTrust.TRUSTED_ANCHOR, true, null, "sid-1").label())));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistered.label absent from fields",
        () -> assertFalse(new SecurityKeyRegistered(T0, "alice", KEY_REF, AAGUID, "packed", AttestationTrust.TRUSTED_ANCHOR, true, null, "sid-1")
            .auditFields().containsKey("label"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistered.sessionRef blank",
        () -> assertNull(new SecurityKeyRegistered(T0, "alice", KEY_REF, AAGUID, "packed", AttestationTrust.TRUSTED_ANCHOR, true, " Nitrokey 3 ", " ").sessionRef())));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistered.sessionRef null",
        () -> assertNull(new SecurityKeyRegistered(T0, "alice", KEY_REF, AAGUID, "packed", AttestationTrust.TRUSTED_ANCHOR, true, " Nitrokey 3 ", null).sessionRef())));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistered.sessionRef absent from fields",
        () -> assertFalse(new SecurityKeyRegistered(T0, "alice", KEY_REF, AAGUID, "packed", AttestationTrust.TRUSTED_ANCHOR, true, " Nitrokey 3 ", null)
            .auditFields().containsKey("sessionRef"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistrationRejected.aaguid null",
        () -> assertFalse(new SecurityKeyRegistrationRejected(T0, "alice", "webauthn/signature-invalid", null, "sid-1", 3)
            .auditFields().containsKey("aaguid"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistrationRejected.sessionRef blank",
        () -> assertNull(new SecurityKeyRegistrationRejected(T0, "alice", "webauthn/signature-invalid", AAGUID, " ", 3).sessionRef())));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistrationRejected.sessionRef null",
        () -> assertNull(new SecurityKeyRegistrationRejected(T0, "alice", "webauthn/signature-invalid", AAGUID, null, 3).sessionRef())));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistrationRejected.sessionRef absent from fields",
        () -> assertFalse(new SecurityKeyRegistrationRejected(T0, "alice", "webauthn/signature-invalid", AAGUID, null, 3)
            .auditFields().containsKey("sessionRef"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRemoved.reason blank",
        () -> assertNull(new SecurityKeyRemoved(T0, "alice", KEY_REF, "actor-1", " ", "sid-1").reason())));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRemoved.reason null",
        () -> assertNull(new SecurityKeyRemoved(T0, "alice", KEY_REF, "actor-1", null, "sid-1").reason())));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRemoved.reason absent from fields",
        () -> assertFalse(new SecurityKeyRemoved(T0, "alice", KEY_REF, "actor-1", null, "sid-1")
            .auditFields().containsKey("reason"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInSucceeded.sessionRef blank",
        () -> assertNull(new SecurityKeySignInSucceeded(T0, "alice", KEY_REF, ProofUse.STEP_UP, true, " ").sessionRef())));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInSucceeded.sessionRef null",
        () -> assertNull(new SecurityKeySignInSucceeded(T0, "alice", KEY_REF, ProofUse.STEP_UP, true, null).sessionRef())));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInSucceeded.sessionRef absent from fields",
        () -> assertFalse(new SecurityKeySignInSucceeded(T0, "alice", KEY_REF, ProofUse.STEP_UP, true, null)
            .auditFields().containsKey("sessionRef"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInFailed.subjectId blank",
        () -> assertNull(new SecurityKeySignInFailed(T0, " ", KEY_REF, ProofUse.STEP_UP, "webauthn/signature-invalid", "clientAddress-1", "sid-1", 3).subjectId())));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInFailed.subjectId null",
        () -> assertNull(new SecurityKeySignInFailed(T0, null, KEY_REF, ProofUse.STEP_UP, "webauthn/signature-invalid", "clientAddress-1", "sid-1", 3).subjectId())));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInFailed.keyRef blank",
        () -> assertNull(new SecurityKeySignInFailed(T0, "alice", " ", ProofUse.STEP_UP, "webauthn/signature-invalid", "clientAddress-1", "sid-1", 3).keyRef())));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInFailed.keyRef null",
        () -> assertNull(new SecurityKeySignInFailed(T0, "alice", null, ProofUse.STEP_UP, "webauthn/signature-invalid", "clientAddress-1", "sid-1", 3).keyRef())));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInFailed.keyRef absent from fields",
        () -> assertFalse(new SecurityKeySignInFailed(T0, "alice", null, ProofUse.STEP_UP, "webauthn/signature-invalid", "clientAddress-1", "sid-1", 3)
            .auditFields().containsKey("keyRef"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInFailed.clientAddress blank",
        () -> assertNull(new SecurityKeySignInFailed(T0, "alice", KEY_REF, ProofUse.STEP_UP, "webauthn/signature-invalid", " ", "sid-1", 3).clientAddress())));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInFailed.clientAddress null",
        () -> assertNull(new SecurityKeySignInFailed(T0, "alice", KEY_REF, ProofUse.STEP_UP, "webauthn/signature-invalid", null, "sid-1", 3).clientAddress())));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInFailed.clientAddress absent from fields",
        () -> assertFalse(new SecurityKeySignInFailed(T0, "alice", KEY_REF, ProofUse.STEP_UP, "webauthn/signature-invalid", null, "sid-1", 3)
            .auditFields().containsKey("client"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInFailed.sessionRef blank",
        () -> assertNull(new SecurityKeySignInFailed(T0, "alice", KEY_REF, ProofUse.STEP_UP, "webauthn/signature-invalid", "clientAddress-1", " ", 3).sessionRef())));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInFailed.sessionRef null",
        () -> assertNull(new SecurityKeySignInFailed(T0, "alice", KEY_REF, ProofUse.STEP_UP, "webauthn/signature-invalid", "clientAddress-1", null, 3).sessionRef())));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInFailed.sessionRef absent from fields",
        () -> assertFalse(new SecurityKeySignInFailed(T0, "alice", KEY_REF, ProofUse.STEP_UP, "webauthn/signature-invalid", "clientAddress-1", null, 3)
            .auditFields().containsKey("sessionRef"))));
    tests.add(DynamicTest.dynamicTest("SecondFactorFailedAfterPassword.clientAddress blank",
        () -> assertNull(new SecondFactorFailedAfterPassword(T0, "alice", ProofMethod.TOTP, "webauthn/signature-invalid", " ", "sid-1").clientAddress())));
    tests.add(DynamicTest.dynamicTest("SecondFactorFailedAfterPassword.clientAddress null",
        () -> assertNull(new SecondFactorFailedAfterPassword(T0, "alice", ProofMethod.TOTP, "webauthn/signature-invalid", null, "sid-1").clientAddress())));
    tests.add(DynamicTest.dynamicTest("SecondFactorFailedAfterPassword.clientAddress absent from fields",
        () -> assertFalse(new SecondFactorFailedAfterPassword(T0, "alice", ProofMethod.TOTP, "webauthn/signature-invalid", null, "sid-1")
            .auditFields().containsKey("client"))));
    tests.add(DynamicTest.dynamicTest("SecondFactorFailedAfterPassword.sessionRef blank",
        () -> assertNull(new SecondFactorFailedAfterPassword(T0, "alice", ProofMethod.TOTP, "webauthn/signature-invalid", "clientAddress-1", " ").sessionRef())));
    tests.add(DynamicTest.dynamicTest("SecondFactorFailedAfterPassword.sessionRef null",
        () -> assertNull(new SecondFactorFailedAfterPassword(T0, "alice", ProofMethod.TOTP, "webauthn/signature-invalid", "clientAddress-1", null).sessionRef())));
    tests.add(DynamicTest.dynamicTest("SecondFactorFailedAfterPassword.sessionRef absent from fields",
        () -> assertFalse(new SecondFactorFailedAfterPassword(T0, "alice", ProofMethod.TOTP, "webauthn/signature-invalid", "clientAddress-1", null)
            .auditFields().containsKey("sessionRef"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRequirementAdded.enrolmentDeadline null",
        () -> assertFalse(new SecurityKeyRequirementAdded(T0, "alice", "role-1", null, "assignedBy-1", "sid-1")
            .auditFields().containsKey("enrolmentDeadline"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRequirementAdded.assignedBy blank",
        () -> assertNull(new SecurityKeyRequirementAdded(T0, "alice", "role-1", LATER, " ", "sid-1").assignedBy())));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRequirementAdded.assignedBy null",
        () -> assertNull(new SecurityKeyRequirementAdded(T0, "alice", "role-1", LATER, null, "sid-1").assignedBy())));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRequirementAdded.assignedBy absent from fields",
        () -> assertFalse(new SecurityKeyRequirementAdded(T0, "alice", "role-1", LATER, null, "sid-1")
            .auditFields().containsKey("assignedBy"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRequirementUnmet.role blank",
        () -> assertNull(new SecurityKeyRequirementUnmet(T0, "alice", " ", SecurityKeyRequirementUnmet.Reason.values()[SecurityKeyRequirementUnmet.Reason.values().length - 1], "sid-1").role())));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRequirementUnmet.role null",
        () -> assertNull(new SecurityKeyRequirementUnmet(T0, "alice", null, SecurityKeyRequirementUnmet.Reason.values()[SecurityKeyRequirementUnmet.Reason.values().length - 1], "sid-1").role())));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRequirementUnmet.role absent from fields",
        () -> assertFalse(new SecurityKeyRequirementUnmet(T0, "alice", null, SecurityKeyRequirementUnmet.Reason.values()[SecurityKeyRequirementUnmet.Reason.values().length - 1], "sid-1")
            .auditFields().containsKey("role"))));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRequirementUnmet.sessionRef blank",
        () -> assertNull(new SecurityKeyRequirementUnmet(T0, "alice", "role-1", SecurityKeyRequirementUnmet.Reason.values()[SecurityKeyRequirementUnmet.Reason.values().length - 1], " ").sessionRef())));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRequirementUnmet.sessionRef null",
        () -> assertNull(new SecurityKeyRequirementUnmet(T0, "alice", "role-1", SecurityKeyRequirementUnmet.Reason.values()[SecurityKeyRequirementUnmet.Reason.values().length - 1], null).sessionRef())));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRequirementUnmet.sessionRef absent from fields",
        () -> assertFalse(new SecurityKeyRequirementUnmet(T0, "alice", "role-1", SecurityKeyRequirementUnmet.Reason.values()[SecurityKeyRequirementUnmet.Reason.values().length - 1], null)
            .auditFields().containsKey("sessionRef"))));
    tests.add(DynamicTest.dynamicTest("StepUpSatisfied.route blank",
        () -> assertNull(new StepUpSatisfied(T0, "alice", " ", "method-1", ProofMethod.SECURITY_KEY, "sid-1").route())));
    tests.add(DynamicTest.dynamicTest("StepUpSatisfied.route null",
        () -> assertNull(new StepUpSatisfied(T0, "alice", null, "method-1", ProofMethod.SECURITY_KEY, "sid-1").route())));
    tests.add(DynamicTest.dynamicTest("StepUpSatisfied.route absent from fields",
        () -> assertFalse(new StepUpSatisfied(T0, "alice", null, "method-1", ProofMethod.SECURITY_KEY, "sid-1")
            .auditFields().containsKey("route"))));
    tests.add(DynamicTest.dynamicTest("StepUpSatisfied.sessionRef blank",
        () -> assertNull(new StepUpSatisfied(T0, "alice", "route-1", "method-1", ProofMethod.SECURITY_KEY, " ").sessionRef())));
    tests.add(DynamicTest.dynamicTest("StepUpSatisfied.sessionRef null",
        () -> assertNull(new StepUpSatisfied(T0, "alice", "route-1", "method-1", ProofMethod.SECURITY_KEY, null).sessionRef())));
    tests.add(DynamicTest.dynamicTest("StepUpSatisfied.sessionRef absent from fields",
        () -> assertFalse(new StepUpSatisfied(T0, "alice", "route-1", "method-1", ProofMethod.SECURITY_KEY, null)
            .auditFields().containsKey("sessionRef"))));
    tests.add(DynamicTest.dynamicTest("RecoveryCodesGenerated.actor blank",
        () -> assertNull(new RecoveryCodesGenerated(T0, "alice", 3, 3L, " ", "sid-1").actor())));
    tests.add(DynamicTest.dynamicTest("RecoveryCodesGenerated.actor null",
        () -> assertNull(new RecoveryCodesGenerated(T0, "alice", 3, 3L, null, "sid-1").actor())));
    tests.add(DynamicTest.dynamicTest("RecoveryCodesGenerated.actor absent from fields",
        () -> assertFalse(new RecoveryCodesGenerated(T0, "alice", 3, 3L, null, "sid-1")
            .auditFields().containsKey("actor"))));
    tests.add(DynamicTest.dynamicTest("RecoveryCodeUsed.sessionRef blank",
        () -> assertNull(new RecoveryCodeUsed(T0, "alice", 3L, 2, " ").sessionRef())));
    tests.add(DynamicTest.dynamicTest("RecoveryCodeUsed.sessionRef null",
        () -> assertNull(new RecoveryCodeUsed(T0, "alice", 3L, 2, null).sessionRef())));
    tests.add(DynamicTest.dynamicTest("RecoveryCodeUsed.sessionRef absent from fields",
        () -> assertFalse(new RecoveryCodeUsed(T0, "alice", 3L, 2, null)
            .auditFields().containsKey("sessionRef"))));
    tests.add(DynamicTest.dynamicTest("RecoveryCodeRejected.subjectId blank",
        () -> assertNull(new RecoveryCodeRejected(T0, " ", RecoveryCodeRejected.Reason.values()[RecoveryCodeRejected.Reason.values().length - 1], "sid-1", 3).subjectId())));
    tests.add(DynamicTest.dynamicTest("RecoveryCodeRejected.subjectId null",
        () -> assertNull(new RecoveryCodeRejected(T0, null, RecoveryCodeRejected.Reason.values()[RecoveryCodeRejected.Reason.values().length - 1], "sid-1", 3).subjectId())));
    tests.add(DynamicTest.dynamicTest("SecurityKeysReset.approver blank",
        () -> assertNull(new SecurityKeysReset(T0, "alice", "actor-1", " ", "reason-1", 2, "sid-1").approver())));
    tests.add(DynamicTest.dynamicTest("SecurityKeysReset.approver null",
        () -> assertNull(new SecurityKeysReset(T0, "alice", "actor-1", null, "reason-1", 2, "sid-1").approver())));
    tests.add(DynamicTest.dynamicTest("SecurityKeysReset.approver absent from fields",
        () -> assertFalse(new SecurityKeysReset(T0, "alice", "actor-1", null, "reason-1", 2, "sid-1")
            .auditFields().containsKey("approver"))));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkIssued.actor blank",
        () -> assertNull(new EnrolmentLinkIssued(T0, "alice", EnrolmentLinkPurpose.EMERGENCY, "selector-1", LATER, " ", "sid-1").actor())));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkIssued.actor null",
        () -> assertNull(new EnrolmentLinkIssued(T0, "alice", EnrolmentLinkPurpose.EMERGENCY, "selector-1", LATER, null, "sid-1").actor())));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkIssued.actor absent from fields",
        () -> assertFalse(new EnrolmentLinkIssued(T0, "alice", EnrolmentLinkPurpose.EMERGENCY, "selector-1", LATER, null, "sid-1")
            .auditFields().containsKey("actor"))));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkRedeemed.sessionRef blank",
        () -> assertNull(new EnrolmentLinkRedeemed(T0, "alice", EnrolmentLinkPurpose.EMERGENCY, "selector-1", " ").sessionRef())));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkRedeemed.sessionRef null",
        () -> assertNull(new EnrolmentLinkRedeemed(T0, "alice", EnrolmentLinkPurpose.EMERGENCY, "selector-1", null).sessionRef())));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkRedeemed.sessionRef absent from fields",
        () -> assertFalse(new EnrolmentLinkRedeemed(T0, "alice", EnrolmentLinkPurpose.EMERGENCY, "selector-1", null)
            .auditFields().containsKey("sessionRef"))));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkRejected.subjectId blank",
        () -> assertNull(new EnrolmentLinkRejected(T0, " ", "selector-1", EnrolmentLinkRejected.Reason.values()[EnrolmentLinkRejected.Reason.values().length - 1], "sid-1", 3).subjectId())));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkRejected.subjectId null",
        () -> assertNull(new EnrolmentLinkRejected(T0, null, "selector-1", EnrolmentLinkRejected.Reason.values()[EnrolmentLinkRejected.Reason.values().length - 1], "sid-1", 3).subjectId())));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkRejected.selector blank",
        () -> assertNull(new EnrolmentLinkRejected(T0, "alice", " ", EnrolmentLinkRejected.Reason.values()[EnrolmentLinkRejected.Reason.values().length - 1], "sid-1", 3).selector())));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkRejected.selector null",
        () -> assertNull(new EnrolmentLinkRejected(T0, "alice", null, EnrolmentLinkRejected.Reason.values()[EnrolmentLinkRejected.Reason.values().length - 1], "sid-1", 3).selector())));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkRejected.selector absent from fields",
        () -> assertFalse(new EnrolmentLinkRejected(T0, "alice", null, EnrolmentLinkRejected.Reason.values()[EnrolmentLinkRejected.Reason.values().length - 1], "sid-1", 3)
            .auditFields().containsKey("selector"))));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessIssued.host blank",
        () -> assertNull(new EmergencyAccessIssued(T0, "alice", "selector-1", LATER, " ").host())));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessIssued.host null",
        () -> assertNull(new EmergencyAccessIssued(T0, "alice", "selector-1", LATER, null).host())));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessIssued.host absent from fields",
        () -> assertFalse(new EmergencyAccessIssued(T0, "alice", "selector-1", LATER, null)
            .auditFields().containsKey("host"))));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessRedeemed.sessionRef blank",
        () -> assertNull(new EmergencyAccessRedeemed(T0, "alice", "selector-1", 2, " ").sessionRef())));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessRedeemed.sessionRef null",
        () -> assertNull(new EmergencyAccessRedeemed(T0, "alice", "selector-1", 2, null).sessionRef())));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessRedeemed.sessionRef absent from fields",
        () -> assertFalse(new EmergencyAccessRedeemed(T0, "alice", "selector-1", 2, null)
            .auditFields().containsKey("sessionRef"))));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessRejected.subjectId blank",
        () -> assertNull(new EmergencyAccessRejected(T0, " ", EmergencyAccessRejected.Reason.values()[EmergencyAccessRejected.Reason.values().length - 1], "sid-1", 3).subjectId())));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessRejected.subjectId null",
        () -> assertNull(new EmergencyAccessRejected(T0, null, EmergencyAccessRejected.Reason.values()[EmergencyAccessRejected.Reason.values().length - 1], "sid-1", 3).subjectId())));
    tests.add(DynamicTest.dynamicTest("TotpEnrolled.sessionRef blank",
        () -> assertNull(new TotpEnrolled(T0, "alice", TotpAlgorithm.SHA256, 8, true, " ").sessionRef())));
    tests.add(DynamicTest.dynamicTest("TotpEnrolled.sessionRef null",
        () -> assertNull(new TotpEnrolled(T0, "alice", TotpAlgorithm.SHA256, 8, true, null).sessionRef())));
    tests.add(DynamicTest.dynamicTest("TotpEnrolled.sessionRef absent from fields",
        () -> assertFalse(new TotpEnrolled(T0, "alice", TotpAlgorithm.SHA256, 8, true, null)
            .auditFields().containsKey("sessionRef"))));
    tests.add(DynamicTest.dynamicTest("TotpVerified.sessionRef blank",
        () -> assertNull(new TotpVerified(T0, "alice", ProofUse.STEP_UP, " ").sessionRef())));
    tests.add(DynamicTest.dynamicTest("TotpVerified.sessionRef null",
        () -> assertNull(new TotpVerified(T0, "alice", ProofUse.STEP_UP, null).sessionRef())));
    tests.add(DynamicTest.dynamicTest("TotpVerified.sessionRef absent from fields",
        () -> assertFalse(new TotpVerified(T0, "alice", ProofUse.STEP_UP, null)
            .auditFields().containsKey("sessionRef"))));
    tests.add(DynamicTest.dynamicTest("TotpRejected.sessionRef blank",
        () -> assertNull(new TotpRejected(T0, "alice", ProofUse.STEP_UP, TotpRejected.Reason.values()[TotpRejected.Reason.values().length - 1], " ", 3).sessionRef())));
    tests.add(DynamicTest.dynamicTest("TotpRejected.sessionRef null",
        () -> assertNull(new TotpRejected(T0, "alice", ProofUse.STEP_UP, TotpRejected.Reason.values()[TotpRejected.Reason.values().length - 1], null, 3).sessionRef())));
    tests.add(DynamicTest.dynamicTest("TotpRejected.sessionRef absent from fields",
        () -> assertFalse(new TotpRejected(T0, "alice", ProofUse.STEP_UP, TotpRejected.Reason.values()[TotpRejected.Reason.values().length - 1], null, 3)
            .auditFields().containsKey("sessionRef"))));
    tests.add(DynamicTest.dynamicTest("FederatedStepUpSubjectMismatch.subjectId blank",
        () -> assertNull(new FederatedStepUpSubjectMismatch(T0, " ", "issuer-1", "presentedIssuer-1", "expectedSubject-1", "presentedSubject-1", "sid-1").subjectId())));
    tests.add(DynamicTest.dynamicTest("FederatedStepUpSubjectMismatch.subjectId null",
        () -> assertNull(new FederatedStepUpSubjectMismatch(T0, null, "issuer-1", "presentedIssuer-1", "expectedSubject-1", "presentedSubject-1", "sid-1").subjectId())));
    tests.add(DynamicTest.dynamicTest("FederatedStepUpSubjectMismatch.presentedIssuer blank",
        () -> assertNull(new FederatedStepUpSubjectMismatch(T0, "alice", "issuer-1", " ", "expectedSubject-1", "presentedSubject-1", "sid-1").presentedIssuer())));
    tests.add(DynamicTest.dynamicTest("FederatedStepUpSubjectMismatch.presentedIssuer null",
        () -> assertNull(new FederatedStepUpSubjectMismatch(T0, "alice", "issuer-1", null, "expectedSubject-1", "presentedSubject-1", "sid-1").presentedIssuer())));
    tests.add(DynamicTest.dynamicTest("FederatedStepUpSubjectMismatch.presentedIssuer absent from fields",
        () -> assertFalse(new FederatedStepUpSubjectMismatch(T0, "alice", "issuer-1", null, "expectedSubject-1", "presentedSubject-1", "sid-1")
            .auditFields().containsKey("presentedIssuer"))));
    tests.add(DynamicTest.dynamicTest("FederatedStepUpSubjectMismatch.sessionRef blank",
        () -> assertNull(new FederatedStepUpSubjectMismatch(T0, "alice", "issuer-1", "presentedIssuer-1", "expectedSubject-1", "presentedSubject-1", " ").sessionRef())));
    tests.add(DynamicTest.dynamicTest("FederatedStepUpSubjectMismatch.sessionRef null",
        () -> assertNull(new FederatedStepUpSubjectMismatch(T0, "alice", "issuer-1", "presentedIssuer-1", "expectedSubject-1", "presentedSubject-1", null).sessionRef())));
    tests.add(DynamicTest.dynamicTest("FederatedStepUpSubjectMismatch.sessionRef absent from fields",
        () -> assertFalse(new FederatedStepUpSubjectMismatch(T0, "alice", "issuer-1", "presentedIssuer-1", "expectedSubject-1", "presentedSubject-1", null)
            .auditFields().containsKey("sessionRef"))));
    return tests.stream();
  }

  @TestFactory
  @DisplayName("auditFields lists every component in order")
  Stream<DynamicTest> auditFieldsInOrder() {
    List<DynamicTest> tests = new ArrayList<>();
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistered", () -> {
      Map<String, String> expected = new LinkedHashMap<>();
      expected.put("subject", "alice");
      expected.put("keyRef", KEY_REF);
      expected.put("aaguid", AAGUID.toString());
      expected.put("attestationFormat", "packed");
      expected.put("attestationTrust", AttestationTrust.TRUSTED_ANCHOR.name());
      expected.put("backupEligible", String.valueOf(true));
      expected.put("label", "Nitrokey 3");
      expected.put("sessionRef", SessionRef.of("sid-1"));
      SecurityKeyRegistered event = new SecurityKeyRegistered(T0, "alice", KEY_REF, AAGUID, "packed", AttestationTrust.TRUSTED_ANCHOR, true, " Nitrokey 3 ", "sid-1");
      assertEquals(List.copyOf(expected.entrySet()),
          List.copyOf(event.auditFields().entrySet()));
      assertEquals(T0, event.timestamp());
      assertEquals("alice", event.subjectId());
    }));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistrationRejected", () -> {
      Map<String, String> expected = new LinkedHashMap<>();
      expected.put("subject", "alice");
      expected.put("failureCode", "webauthn/signature-invalid");
      expected.put("aaguid", AAGUID.toString());
      expected.put("sessionRef", SessionRef.of("sid-1"));
      expected.put("refusals", String.valueOf(3));
      SecurityKeyRegistrationRejected event = new SecurityKeyRegistrationRejected(T0, "alice", "webauthn/signature-invalid", AAGUID, "sid-1", 3);
      assertEquals(List.copyOf(expected.entrySet()),
          List.copyOf(event.auditFields().entrySet()));
      assertEquals(T0, event.timestamp());
      assertEquals("alice", event.subjectId());
    }));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRegistrationRejected single refusal",
        () -> assertEquals(1, new SecurityKeyRegistrationRejected(T0, "alice", "webauthn/signature-invalid", AAGUID, "sid-1").refusals())));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRemoved", () -> {
      Map<String, String> expected = new LinkedHashMap<>();
      expected.put("subject", "alice");
      expected.put("keyRef", KEY_REF);
      expected.put("actor", "actor-1");
      expected.put("reason", "reason-1");
      expected.put("sessionRef", SessionRef.of("sid-1"));
      SecurityKeyRemoved event = new SecurityKeyRemoved(T0, "alice", KEY_REF, "actor-1", "reason-1", "sid-1");
      assertEquals(List.copyOf(expected.entrySet()),
          List.copyOf(event.auditFields().entrySet()));
      assertEquals(T0, event.timestamp());
      assertEquals("alice", event.subjectId());
    }));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInSucceeded", () -> {
      Map<String, String> expected = new LinkedHashMap<>();
      expected.put("subject", "alice");
      expected.put("keyRef", KEY_REF);
      expected.put("use", ProofUse.STEP_UP.name());
      expected.put("userVerified", String.valueOf(true));
      expected.put("sessionRef", SessionRef.of("sid-1"));
      SecurityKeySignInSucceeded event = new SecurityKeySignInSucceeded(T0, "alice", KEY_REF, ProofUse.STEP_UP, true, "sid-1");
      assertEquals(List.copyOf(expected.entrySet()),
          List.copyOf(event.auditFields().entrySet()));
      assertEquals(T0, event.timestamp());
      assertEquals("alice", event.subjectId());
    }));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInFailed", () -> {
      Map<String, String> expected = new LinkedHashMap<>();
      expected.put("subject", "alice");
      expected.put("keyRef", KEY_REF);
      expected.put("use", ProofUse.STEP_UP.name());
      expected.put("failureCode", "webauthn/signature-invalid");
      expected.put("client", "clientAddress-1");
      expected.put("sessionRef", SessionRef.of("sid-1"));
      expected.put("refusals", String.valueOf(3));
      SecurityKeySignInFailed event = new SecurityKeySignInFailed(T0, "alice", KEY_REF, ProofUse.STEP_UP, "webauthn/signature-invalid", "clientAddress-1", "sid-1", 3);
      assertEquals(List.copyOf(expected.entrySet()),
          List.copyOf(event.auditFields().entrySet()));
      assertEquals(T0, event.timestamp());
      assertEquals("alice", event.subjectId());
    }));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignInFailed single refusal",
        () -> assertEquals(1, new SecurityKeySignInFailed(T0, "alice", KEY_REF, ProofUse.STEP_UP, "webauthn/signature-invalid", "clientAddress-1", "sid-1").refusals())));
    tests.add(DynamicTest.dynamicTest("SecondFactorFailedAfterPassword", () -> {
      Map<String, String> expected = new LinkedHashMap<>();
      expected.put("subject", "alice");
      expected.put("factor", ProofMethod.TOTP.name());
      expected.put("failureCode", "webauthn/signature-invalid");
      expected.put("client", "clientAddress-1");
      expected.put("sessionRef", SessionRef.of("sid-1"));
      SecondFactorFailedAfterPassword event = new SecondFactorFailedAfterPassword(T0, "alice", ProofMethod.TOTP, "webauthn/signature-invalid", "clientAddress-1", "sid-1");
      assertEquals(List.copyOf(expected.entrySet()),
          List.copyOf(event.auditFields().entrySet()));
      assertEquals(T0, event.timestamp());
      assertEquals("alice", event.subjectId());
    }));
    tests.add(DynamicTest.dynamicTest("SecurityKeySignCountRegressed", () -> {
      Map<String, String> expected = new LinkedHashMap<>();
      expected.put("subject", "alice");
      expected.put("keyRef", KEY_REF);
      expected.put("storedCount", String.valueOf(5L));
      expected.put("presentedCount", String.valueOf(5L));
      expected.put("sessionRef", SessionRef.of("sid-1"));
      SecurityKeySignCountRegressed event = new SecurityKeySignCountRegressed(T0, "alice", KEY_REF, 5L, 5L, "sid-1");
      assertEquals(List.copyOf(expected.entrySet()),
          List.copyOf(event.auditFields().entrySet()));
      assertEquals(T0, event.timestamp());
      assertEquals("alice", event.subjectId());
    }));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRequirementAdded", () -> {
      Map<String, String> expected = new LinkedHashMap<>();
      expected.put("subject", "alice");
      expected.put("role", "role-1");
      expected.put("enrolmentDeadline", LATER.toString());
      expected.put("assignedBy", "assignedBy-1");
      expected.put("sessionRef", SessionRef.of("sid-1"));
      SecurityKeyRequirementAdded event = new SecurityKeyRequirementAdded(T0, "alice", "role-1", LATER, "assignedBy-1", "sid-1");
      assertEquals(List.copyOf(expected.entrySet()),
          List.copyOf(event.auditFields().entrySet()));
      assertEquals(T0, event.timestamp());
      assertEquals("alice", event.subjectId());
    }));
    tests.add(DynamicTest.dynamicTest("SecurityKeyRequirementUnmet", () -> {
      Map<String, String> expected = new LinkedHashMap<>();
      expected.put("subject", "alice");
      expected.put("role", "role-1");
      expected.put("reason", SecurityKeyRequirementUnmet.Reason.values()[SecurityKeyRequirementUnmet.Reason.values().length - 1].name());
      expected.put("sessionRef", SessionRef.of("sid-1"));
      SecurityKeyRequirementUnmet event = new SecurityKeyRequirementUnmet(T0, "alice", "role-1", SecurityKeyRequirementUnmet.Reason.values()[SecurityKeyRequirementUnmet.Reason.values().length - 1], "sid-1");
      assertEquals(List.copyOf(expected.entrySet()),
          List.copyOf(event.auditFields().entrySet()));
      assertEquals(T0, event.timestamp());
      assertEquals("alice", event.subjectId());
    }));
    tests.add(DynamicTest.dynamicTest("StepUpSatisfied", () -> {
      Map<String, String> expected = new LinkedHashMap<>();
      expected.put("subject", "alice");
      expected.put("route", "route-1");
      expected.put("method", "method-1");
      expected.put("proof", ProofMethod.SECURITY_KEY.name());
      expected.put("sessionRef", SessionRef.of("sid-1"));
      StepUpSatisfied event = new StepUpSatisfied(T0, "alice", "route-1", "method-1", ProofMethod.SECURITY_KEY, "sid-1");
      assertEquals(List.copyOf(expected.entrySet()),
          List.copyOf(event.auditFields().entrySet()));
      assertEquals(T0, event.timestamp());
      assertEquals("alice", event.subjectId());
    }));
    tests.add(DynamicTest.dynamicTest("RecoveryCodesGenerated", () -> {
      Map<String, String> expected = new LinkedHashMap<>();
      expected.put("subject", "alice");
      expected.put("count", String.valueOf(3));
      expected.put("generation", String.valueOf(3L));
      expected.put("actor", "actor-1");
      expected.put("sessionRef", SessionRef.of("sid-1"));
      RecoveryCodesGenerated event = new RecoveryCodesGenerated(T0, "alice", 3, 3L, "actor-1", "sid-1");
      assertEquals(List.copyOf(expected.entrySet()),
          List.copyOf(event.auditFields().entrySet()));
      assertEquals(T0, event.timestamp());
      assertEquals("alice", event.subjectId());
    }));
    tests.add(DynamicTest.dynamicTest("RecoveryCodeUsed", () -> {
      Map<String, String> expected = new LinkedHashMap<>();
      expected.put("subject", "alice");
      expected.put("generation", String.valueOf(3L));
      expected.put("remaining", String.valueOf(2));
      expected.put("sessionRef", SessionRef.of("sid-1"));
      RecoveryCodeUsed event = new RecoveryCodeUsed(T0, "alice", 3L, 2, "sid-1");
      assertEquals(List.copyOf(expected.entrySet()),
          List.copyOf(event.auditFields().entrySet()));
      assertEquals(T0, event.timestamp());
      assertEquals("alice", event.subjectId());
    }));
    tests.add(DynamicTest.dynamicTest("RecoveryCodeRejected", () -> {
      Map<String, String> expected = new LinkedHashMap<>();
      expected.put("subject", "alice");
      expected.put("reason", RecoveryCodeRejected.Reason.values()[RecoveryCodeRejected.Reason.values().length - 1].name());
      expected.put("sessionRef", SessionRef.of("sid-1"));
      expected.put("refusals", String.valueOf(3));
      RecoveryCodeRejected event = new RecoveryCodeRejected(T0, "alice", RecoveryCodeRejected.Reason.values()[RecoveryCodeRejected.Reason.values().length - 1], "sid-1", 3);
      assertEquals(List.copyOf(expected.entrySet()),
          List.copyOf(event.auditFields().entrySet()));
      assertEquals(T0, event.timestamp());
      assertEquals("alice", event.subjectId());
    }));
    tests.add(DynamicTest.dynamicTest("RecoveryCodeRejected single refusal",
        () -> assertEquals(1, new RecoveryCodeRejected(T0, "alice", RecoveryCodeRejected.Reason.values()[RecoveryCodeRejected.Reason.values().length - 1], "sid-1").refusals())));
    tests.add(DynamicTest.dynamicTest("SecurityKeysReset", () -> {
      Map<String, String> expected = new LinkedHashMap<>();
      expected.put("subject", "alice");
      expected.put("actor", "actor-1");
      expected.put("approver", "approver-1");
      expected.put("reason", "reason-1");
      expected.put("revokedKeys", String.valueOf(2));
      expected.put("sessionRef", SessionRef.of("sid-1"));
      SecurityKeysReset event = new SecurityKeysReset(T0, "alice", "actor-1", "approver-1", "reason-1", 2, "sid-1");
      assertEquals(List.copyOf(expected.entrySet()),
          List.copyOf(event.auditFields().entrySet()));
      assertEquals(T0, event.timestamp());
      assertEquals("alice", event.subjectId());
    }));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkIssued", () -> {
      Map<String, String> expected = new LinkedHashMap<>();
      expected.put("subject", "alice");
      expected.put("purpose", EnrolmentLinkPurpose.EMERGENCY.name());
      expected.put("selector", "selector-1");
      expected.put("expiresAt", LATER.toString());
      expected.put("actor", "actor-1");
      expected.put("sessionRef", SessionRef.of("sid-1"));
      EnrolmentLinkIssued event = new EnrolmentLinkIssued(T0, "alice", EnrolmentLinkPurpose.EMERGENCY, "selector-1", LATER, "actor-1", "sid-1");
      assertEquals(List.copyOf(expected.entrySet()),
          List.copyOf(event.auditFields().entrySet()));
      assertEquals(T0, event.timestamp());
      assertEquals("alice", event.subjectId());
    }));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkRedeemed", () -> {
      Map<String, String> expected = new LinkedHashMap<>();
      expected.put("subject", "alice");
      expected.put("purpose", EnrolmentLinkPurpose.EMERGENCY.name());
      expected.put("selector", "selector-1");
      expected.put("sessionRef", SessionRef.of("sid-1"));
      EnrolmentLinkRedeemed event = new EnrolmentLinkRedeemed(T0, "alice", EnrolmentLinkPurpose.EMERGENCY, "selector-1", "sid-1");
      assertEquals(List.copyOf(expected.entrySet()),
          List.copyOf(event.auditFields().entrySet()));
      assertEquals(T0, event.timestamp());
      assertEquals("alice", event.subjectId());
    }));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkRejected", () -> {
      Map<String, String> expected = new LinkedHashMap<>();
      expected.put("subject", "alice");
      expected.put("selector", "selector-1");
      expected.put("reason", EnrolmentLinkRejected.Reason.values()[EnrolmentLinkRejected.Reason.values().length - 1].name());
      expected.put("sessionRef", SessionRef.of("sid-1"));
      expected.put("refusals", String.valueOf(3));
      EnrolmentLinkRejected event = new EnrolmentLinkRejected(T0, "alice", "selector-1", EnrolmentLinkRejected.Reason.values()[EnrolmentLinkRejected.Reason.values().length - 1], "sid-1", 3);
      assertEquals(List.copyOf(expected.entrySet()),
          List.copyOf(event.auditFields().entrySet()));
      assertEquals(T0, event.timestamp());
      assertEquals("alice", event.subjectId());
    }));
    tests.add(DynamicTest.dynamicTest("EnrolmentLinkRejected single refusal",
        () -> assertEquals(1, new EnrolmentLinkRejected(T0, "alice", "selector-1", EnrolmentLinkRejected.Reason.values()[EnrolmentLinkRejected.Reason.values().length - 1], "sid-1").refusals())));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessIssued", () -> {
      Map<String, String> expected = new LinkedHashMap<>();
      expected.put("subject", "alice");
      expected.put("selector", "selector-1");
      expected.put("expiresAt", LATER.toString());
      expected.put("host", "host-1");
      EmergencyAccessIssued event = new EmergencyAccessIssued(T0, "alice", "selector-1", LATER, "host-1");
      assertEquals(List.copyOf(expected.entrySet()),
          List.copyOf(event.auditFields().entrySet()));
      assertEquals(T0, event.timestamp());
      assertEquals("alice", event.subjectId());
    }));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessRedeemed", () -> {
      Map<String, String> expected = new LinkedHashMap<>();
      expected.put("subject", "alice");
      expected.put("selector", "selector-1");
      expected.put("revokedKeys", String.valueOf(2));
      expected.put("sessionRef", SessionRef.of("sid-1"));
      EmergencyAccessRedeemed event = new EmergencyAccessRedeemed(T0, "alice", "selector-1", 2, "sid-1");
      assertEquals(List.copyOf(expected.entrySet()),
          List.copyOf(event.auditFields().entrySet()));
      assertEquals(T0, event.timestamp());
      assertEquals("alice", event.subjectId());
    }));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessRejected", () -> {
      Map<String, String> expected = new LinkedHashMap<>();
      expected.put("subject", "alice");
      expected.put("reason", EmergencyAccessRejected.Reason.values()[EmergencyAccessRejected.Reason.values().length - 1].name());
      expected.put("sessionRef", SessionRef.of("sid-1"));
      expected.put("refusals", String.valueOf(3));
      EmergencyAccessRejected event = new EmergencyAccessRejected(T0, "alice", EmergencyAccessRejected.Reason.values()[EmergencyAccessRejected.Reason.values().length - 1], "sid-1", 3);
      assertEquals(List.copyOf(expected.entrySet()),
          List.copyOf(event.auditFields().entrySet()));
      assertEquals(T0, event.timestamp());
      assertEquals("alice", event.subjectId());
    }));
    tests.add(DynamicTest.dynamicTest("EmergencyAccessRejected single refusal",
        () -> assertEquals(1, new EmergencyAccessRejected(T0, "alice", EmergencyAccessRejected.Reason.values()[EmergencyAccessRejected.Reason.values().length - 1], "sid-1").refusals())));
    tests.add(DynamicTest.dynamicTest("TotpEnrolled", () -> {
      Map<String, String> expected = new LinkedHashMap<>();
      expected.put("subject", "alice");
      expected.put("algorithm", TotpAlgorithm.SHA256.name());
      expected.put("digits", String.valueOf(8));
      expected.put("replacedExisting", String.valueOf(true));
      expected.put("sessionRef", SessionRef.of("sid-1"));
      TotpEnrolled event = new TotpEnrolled(T0, "alice", TotpAlgorithm.SHA256, 8, true, "sid-1");
      assertEquals(List.copyOf(expected.entrySet()),
          List.copyOf(event.auditFields().entrySet()));
      assertEquals(T0, event.timestamp());
      assertEquals("alice", event.subjectId());
    }));
    tests.add(DynamicTest.dynamicTest("TotpEnrolmentRejected", () -> {
      Map<String, String> expected = new LinkedHashMap<>();
      expected.put("subject", "alice");
      expected.put("reason", TotpEnrolmentRejected.Reason.values()[TotpEnrolmentRejected.Reason.values().length - 1].name());
      expected.put("sessionRef", SessionRef.of("sid-1"));
      expected.put("refusals", String.valueOf(3));
      TotpEnrolmentRejected event = new TotpEnrolmentRejected(T0, "alice", TotpEnrolmentRejected.Reason.values()[TotpEnrolmentRejected.Reason.values().length - 1], "sid-1", 3);
      assertEquals(List.copyOf(expected.entrySet()),
          List.copyOf(event.auditFields().entrySet()));
      assertEquals(T0, event.timestamp());
      assertEquals("alice", event.subjectId());
    }));
    tests.add(DynamicTest.dynamicTest("TotpEnrolmentRejected single refusal",
        () -> assertEquals(1, new TotpEnrolmentRejected(T0, "alice", TotpEnrolmentRejected.Reason.values()[TotpEnrolmentRejected.Reason.values().length - 1], "sid-1").refusals())));
    tests.add(DynamicTest.dynamicTest("TotpVerified", () -> {
      Map<String, String> expected = new LinkedHashMap<>();
      expected.put("subject", "alice");
      expected.put("use", ProofUse.STEP_UP.name());
      expected.put("sessionRef", SessionRef.of("sid-1"));
      TotpVerified event = new TotpVerified(T0, "alice", ProofUse.STEP_UP, "sid-1");
      assertEquals(List.copyOf(expected.entrySet()),
          List.copyOf(event.auditFields().entrySet()));
      assertEquals(T0, event.timestamp());
      assertEquals("alice", event.subjectId());
    }));
    tests.add(DynamicTest.dynamicTest("TotpRejected", () -> {
      Map<String, String> expected = new LinkedHashMap<>();
      expected.put("subject", "alice");
      expected.put("use", ProofUse.STEP_UP.name());
      expected.put("reason", TotpRejected.Reason.values()[TotpRejected.Reason.values().length - 1].name());
      expected.put("sessionRef", SessionRef.of("sid-1"));
      expected.put("refusals", String.valueOf(3));
      TotpRejected event = new TotpRejected(T0, "alice", ProofUse.STEP_UP, TotpRejected.Reason.values()[TotpRejected.Reason.values().length - 1], "sid-1", 3);
      assertEquals(List.copyOf(expected.entrySet()),
          List.copyOf(event.auditFields().entrySet()));
      assertEquals(T0, event.timestamp());
      assertEquals("alice", event.subjectId());
    }));
    tests.add(DynamicTest.dynamicTest("TotpRejected single refusal",
        () -> assertEquals(1, new TotpRejected(T0, "alice", ProofUse.STEP_UP, TotpRejected.Reason.values()[TotpRejected.Reason.values().length - 1], "sid-1").refusals())));
    tests.add(DynamicTest.dynamicTest("TotpReset", () -> {
      Map<String, String> expected = new LinkedHashMap<>();
      expected.put("subject", "alice");
      expected.put("actor", "actor-1");
      expected.put("reason", "reason-1");
      expected.put("sessionRef", SessionRef.of("sid-1"));
      TotpReset event = new TotpReset(T0, "alice", "actor-1", "reason-1", "sid-1");
      assertEquals(List.copyOf(expected.entrySet()),
          List.copyOf(event.auditFields().entrySet()));
      assertEquals(T0, event.timestamp());
      assertEquals("alice", event.subjectId());
    }));
    tests.add(DynamicTest.dynamicTest("FederatedStepUpSubjectMismatch", () -> {
      Map<String, String> expected = new LinkedHashMap<>();
      expected.put("subject", "alice");
      expected.put("issuer", "issuer-1");
      expected.put("presentedIssuer", "presentedIssuer-1");
      expected.put("expectedSubject", "expectedSubject-1");
      expected.put("presentedSubject", "presentedSubject-1");
      expected.put("sessionRef", SessionRef.of("sid-1"));
      FederatedStepUpSubjectMismatch event = new FederatedStepUpSubjectMismatch(T0, "alice", "issuer-1", "presentedIssuer-1", "expectedSubject-1", "presentedSubject-1", "sid-1");
      assertEquals(List.copyOf(expected.entrySet()),
          List.copyOf(event.auditFields().entrySet()));
      assertEquals(T0, event.timestamp());
      assertEquals("alice", event.subjectId());
    }));
    return tests.stream();
  }

  @Test
  @DisplayName("an AAGUID is canonical UUID text: lower case, malformed text refused")
  void aaguidIsCanonicalText() {
    String upper = AAGUID.toUpperCase(java.util.Locale.ROOT);
    assertEquals(AAGUID, new SecurityKeyRegistered(T0, "alice", KEY_REF, upper, "packed",
        AttestationTrust.TRUSTED_ANCHOR, true, null, null).aaguid());
    assertEquals(AAGUID, new SecurityKeyRegistrationRejected(T0, "alice",
        "webauthn/signature-invalid", upper, null).aaguid());
    UUID random = UUID.randomUUID();
    assertEquals(random.toString(), new SecurityKeyRegistered(T0, "alice", KEY_REF,
        random.toString(), null, AttestationTrust.NONE, false, null, null).aaguid());
    assertNull(new SecurityKeyRegistered(T0, "alice", KEY_REF, " ", null,
        AttestationTrust.NONE, false, null, null).aaguid());
    for (String malformed : List.of("not-a-uuid", "1-1-1-1-1", AAGUID + "0",
        "{" + AAGUID + "}", AAGUID.replace('-', '_'))) {
      assertThrows(IllegalArgumentException.class, () -> new SecurityKeyRegistered(T0, "alice",
          KEY_REF, malformed, null, AttestationTrust.NONE, false, null, null), malformed);
      assertThrows(IllegalArgumentException.class, () -> new SecurityKeyRegistrationRejected(T0,
          "alice", "webauthn/signature-invalid", malformed, null), malformed);
    }
  }

  @Test
  @DisplayName("every record but EmergencyAccessIssued names its session as a SessionRef")
  void everyRecordCarriesASessionRef() throws ReflectiveOperationException {
    for (Class<?> type : MultiFactorAuditEvent.class.getPermittedSubclasses()) {
      boolean carries = false;
      for (RecordComponent component : type.getRecordComponents()) {
        if (component.getName().equals("sessionRef")) {
          assertEquals(String.class, component.getType(), type.getSimpleName());
          carries = true;
        }
      }
      assertEquals(type != EmergencyAccessIssued.class, carries, type.getSimpleName());
    }
    for (MultiFactorAuditEvent event : MultiFactorAuditSamples.all()) {
      if (event instanceof EmergencyAccessIssued) {
        continue;
      }
      Object sessionRef = event.getClass().getMethod("sessionRef").invoke(event);
      assertEquals(SessionRef.of("sid-1"), sessionRef, event.getClass().getSimpleName());
      assertEquals(SessionRef.of("sid-1"), event.auditFields().get("sessionRef"),
          event.getClass().getSimpleName());
    }
  }

  @Test
  @DisplayName("every component has a type the tamper-evident audit chain can canonicalise")
  void everyComponentIsCanonicalisable() {
    for (Class<?> type : MultiFactorAuditEvent.class.getPermittedSubclasses()) {
      for (RecordComponent component : type.getRecordComponents()) {
        Class<?> componentType = component.getType();
        boolean canonicalisable = componentType.isPrimitive()
            || componentType == String.class
            || componentType == Instant.class
            || componentType == Duration.class
            || componentType == Boolean.class
            || Number.class.isAssignableFrom(componentType)
            || componentType.isEnum()
            || componentType.isRecord();
        assertTrue(canonicalisable, type.getSimpleName() + "." + component.getName()
            + " has type " + componentType.getName());
      }
    }
  }
}
