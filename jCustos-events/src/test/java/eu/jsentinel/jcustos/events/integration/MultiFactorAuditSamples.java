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

import eu.jsentinel.jcustos.audit.EmergencyAccessIssued;
import eu.jsentinel.jcustos.audit.EmergencyAccessRedeemed;
import eu.jsentinel.jcustos.audit.EmergencyAccessRejected;
import eu.jsentinel.jcustos.audit.EnrolmentLinkIssued;
import eu.jsentinel.jcustos.audit.EnrolmentLinkRedeemed;
import eu.jsentinel.jcustos.audit.EnrolmentLinkRejected;
import eu.jsentinel.jcustos.audit.FederatedStepUpSubjectMismatch;
import eu.jsentinel.jcustos.audit.MultiFactorAuditEvent;
import eu.jsentinel.jcustos.audit.ProofUse;
import eu.jsentinel.jcustos.audit.RecoveryCodeRejected;
import eu.jsentinel.jcustos.audit.RecoveryCodeUsed;
import eu.jsentinel.jcustos.audit.RecoveryCodesGenerated;
import eu.jsentinel.jcustos.audit.SecondFactorFailedAfterPassword;
import eu.jsentinel.jcustos.audit.SecurityKeyRef;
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
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.totp.TotpAlgorithm;
import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;
import eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose;

import java.time.Instant;
import java.util.List;

/**
 * One instance of every {@code MultiFactorAuditEvent} record of 00.86.00, with every
 * optional component present (generated from the S2a specification).
 */
final class MultiFactorAuditSamples {

  static final Instant T0 = Instant.parse("2026-12-13T10:00:00Z");
  static final Instant LATER = Instant.parse("2026-12-20T10:00:00Z");
  static final String AAGUID = "2cd2f727-f6ca-44da-8f48-5c2e5da000a2";
  static final String KEY_REF = SecurityKeyRef.of(new byte[] {1, 2, 3, 4});

  private MultiFactorAuditSamples() {
  }

  static List<MultiFactorAuditEvent> all() {
    return List.of(
        new SecurityKeyRegistered(T0, "alice", KEY_REF, AAGUID, "packed", AttestationTrust.TRUSTED_ANCHOR, true, " Nitrokey 3 ", "sid-1"),
        new SecurityKeyRegistrationRejected(T0, "alice", "webauthn/signature-invalid", AAGUID, "sid-1", 3),
        new SecurityKeyRemoved(T0, "alice", KEY_REF, "actor-1", "reason-1", "sid-1"),
        new SecurityKeySignInSucceeded(T0, "alice", KEY_REF, ProofUse.STEP_UP, true, "sid-1"),
        new SecurityKeySignInFailed(T0, "alice", KEY_REF, ProofUse.STEP_UP, "webauthn/signature-invalid", "clientAddress-1", "sid-1", 3),
        new SecondFactorFailedAfterPassword(T0, "alice", ProofMethod.TOTP, "webauthn/signature-invalid", "clientAddress-1", "sid-1"),
        new SecurityKeySignCountRegressed(T0, "alice", KEY_REF, 5L, 5L, "sid-1"),
        new SecurityKeyRequirementAdded(T0, "alice", "role-1", LATER, "assignedBy-1", "sid-1"),
        new SecurityKeyRequirementUnmet(T0, "alice", "role-1", SecurityKeyRequirementUnmet.Reason.values()[SecurityKeyRequirementUnmet.Reason.values().length - 1], "sid-1"),
        new StepUpSatisfied(T0, "alice", "route-1", "method-1", ProofMethod.SECURITY_KEY, "sid-1"),
        new RecoveryCodesGenerated(T0, "alice", 3, 3L, "actor-1", "sid-1"),
        new RecoveryCodeUsed(T0, "alice", 3L, 2, "sid-1"),
        new RecoveryCodeRejected(T0, "alice", RecoveryCodeRejected.Reason.values()[RecoveryCodeRejected.Reason.values().length - 1], "sid-1", 3),
        new SecurityKeysReset(T0, "alice", "actor-1", "approver-1", "reason-1", 2, "sid-1"),
        new EnrolmentLinkIssued(T0, "alice", EnrolmentLinkPurpose.EMERGENCY, "selector-1", LATER, "actor-1", "sid-1"),
        new EnrolmentLinkRedeemed(T0, "alice", EnrolmentLinkPurpose.EMERGENCY, "selector-1", "sid-1"),
        new EnrolmentLinkRejected(T0, "alice", "selector-1", EnrolmentLinkRejected.Reason.values()[EnrolmentLinkRejected.Reason.values().length - 1], "sid-1", 3),
        new EmergencyAccessIssued(T0, "alice", "selector-1", LATER, "host-1"),
        new EmergencyAccessRedeemed(T0, "alice", "selector-1", 2, "sid-1"),
        // SC066: the full form, so that host and requested account are covered as well
        new EmergencyAccessRejected(T0, "alice", EmergencyAccessRejected.Reason.values()[EmergencyAccessRejected.Reason.values().length - 1], "sid-1", 3, null, "host-a", "alice"),
        new TotpEnrolled(T0, "alice", TotpAlgorithm.SHA256, 8, true, "sid-1"),
        new TotpEnrolmentRejected(T0, "alice", TotpEnrolmentRejected.Reason.values()[TotpEnrolmentRejected.Reason.values().length - 1], "sid-1", 3),
        new TotpVerified(T0, "alice", ProofUse.STEP_UP, "sid-1"),
        new TotpRejected(T0, "alice", ProofUse.STEP_UP, TotpRejected.Reason.values()[TotpRejected.Reason.values().length - 1], "sid-1", 3),
        new TotpReset(T0, "alice", "actor-1", "reason-1", "sid-1"),
        new FederatedStepUpSubjectMismatch(T0, "alice", "issuer-1", "presentedIssuer-1", "expectedSubject-1", "presentedSubject-1", "sid-1"));
  }
}
