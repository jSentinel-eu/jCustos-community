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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Instant;
import java.util.Objects;

/**
 * Operator-declared, time-bounded credential emergency override.
 *
 * <p>An override is the explicit container for an out-of-band
 * decision: "we are temporarily acting outside the standard
 * policy because of incident {@code reason}". The record is
 * passed to operations that may be invoked during incident
 * response (mass status change, pepper rotation, algorithm
 * deprecation) so the audit trail carries every dimension
 * needed for review (CWE-778, CWE-693, CWE-284).</p>
 *
 * <p>The override is non-executable: instantiating it does not
 * change runtime behaviour. It is consumed by the operations
 * that explicitly require it.</p>
 *
 * <h2>Window and audit (SL037, CWE-778, CWE-672)</h2>
 * <p>{@link MassCredentialStatusChange#forceAllToStatus} accepts the
 * override only while it is {@linkplain #isInEffectAt(Instant) in effect}
 * - {@code effectiveFrom <= now < effectiveTo} by the helper's clock - and
 * refuses a run outside the window before any status changes. Of the
 * components, {@code incidentId} and {@code reason} reach every
 * {@link eu.jsentinel.jcustos.audit.CredentialStatusChanged} of the run
 * (as {@code "<incidentId>/<reason>"}); all five reach the run's
 * {@link eu.jsentinel.jcustos.audit.CredentialMassStatusChanged} summary.
 * Until 00.87.00 neither {@code authorisedBy} nor the window reached any
 * audit record, and an expired override was accepted like a valid one.</p>
 *
 * <p>The record is an unsigned value the caller builds;
 * {@code authorisedBy} is what the caller declares, not an authenticated
 * identity. A second approval required by
 * {@code docs/security/credentials/playbooks/rollback-boundaries.md}
 * belongs in the incident record, outside the framework.</p>
 *
 * @param incidentId    short stable identifier of the incident
 *                      (e.g. {@code "INC-2026-04-pepper-leak"})
 * @param reason        structured reason code
 * @param effectiveFrom start of the override window (inclusive)
 * @param effectiveTo   end of the override window (exclusive) — must
 *                      be after {@code effectiveFrom}; operations
 *                      that consume the override refuse it from
 *                      this instant on (since 00.87.00)
 * @param authorisedBy  operator subject id that authorised the
 *                      override; never the operator's password
 *                      or any other secret
 */
public record EmergencyPolicyOverride(
    String incidentId,
    Reason reason,
    Instant effectiveFrom,
    Instant effectiveTo,
    String authorisedBy) {

  public EmergencyPolicyOverride {
    Objects.requireNonNull(incidentId, "incidentId");
    Objects.requireNonNull(reason, "reason");
    Objects.requireNonNull(effectiveFrom, "effectiveFrom");
    Objects.requireNonNull(effectiveTo, "effectiveTo");
    Objects.requireNonNull(authorisedBy, "authorisedBy");
    if (incidentId.isBlank()) {
      throw new IllegalArgumentException("incidentId must not be blank");
    }
    if (authorisedBy.isBlank()) {
      throw new IllegalArgumentException("authorisedBy must not be blank");
    }
    if (!effectiveTo.isAfter(effectiveFrom)) {
      throw new IllegalArgumentException(
          "effectiveTo must be after effectiveFrom");
    }
  }

  /**
   * Tells whether the override is in effect at {@code instant}: {@code effectiveFrom} is not
   * after it and {@code effectiveTo} is after it - the window is half-open,
   * {@code [effectiveFrom, effectiveTo)} (SL037).
   *
   * @param instant the instant to test; non-null
   * @return {@code true} inside the window, {@code false} before it starts and from its end on
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public boolean isInEffectAt(Instant instant) {
    Objects.requireNonNull(instant, "instant");
    return !instant.isBefore(effectiveFrom) && instant.isBefore(effectiveTo);
  }

  /**
   * Structured incident category. Free-form descriptions live in
   * the playbook documents under
   * {@code docs/security/credentials/playbooks/}.
   */
  public enum Reason {
    /** Pepper key material is suspected or confirmed compromised. */
    PEPPER_COMPROMISE,
    /** A hashing algorithm has lost its acceptable status. */
    ALGORITHM_COMPROMISE,
    /** A cryptographic provider has been revoked or recalled. */
    PROVIDER_COMPROMISE,
    /** Mass forced credential rotation requested. */
    MASS_ROTATION,
    /** Sustained credential reset abuse. */
    RESET_ABUSE,
    /** Other; details live in the incident record, not in this enum. */
    OTHER
  }
}
