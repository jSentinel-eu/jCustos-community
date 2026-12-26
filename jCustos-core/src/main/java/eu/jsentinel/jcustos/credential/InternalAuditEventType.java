/*-
 * #%L
 * Security Core
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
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

package eu.jsentinel.jcustos.credential;


/**
 * Differentiated, internal-only classification of credential verification
 * outcomes. These values are intended for audit sinks, metrics and forensic
 * analysis. They must never be exposed in HTTP responses, UI messages,
 * exception messages or other public surfaces.
 *
 * <p>Public callers consume {@link PublicFailureType} instead; the two
 * vocabularies are deliberately separate so the audit trail can grow over
 * time without weakening enumeration resistance at the perimeter.</p>
 *
 * <p><strong>Append only.</strong> New constants go at the end of the
 * declaration, never between existing ones, and existing constants are
 * neither reordered nor removed. The constants travel inside persisted audit
 * events (for example a {@code CredentialVerificationFailed} in an
 * Eclipse Store audit storage), and Eclipse Store refuses to load a stored
 * enum whose ordinals the new class would shift; an existing storage would no
 * longer open after the upgrade. {@code InternalAuditEventTypeOrderTest} pins
 * the order.</p>
 */
public enum InternalAuditEventType {
  VERIFICATION_SUCCESS,
  VERIFICATION_FAILED_MISMATCH,
  VERIFICATION_FAILED_DECODE_ERROR,
  VERIFICATION_FAILED_UNSUPPORTED_FORMAT_VERSION,
  VERIFICATION_FAILED_UNSUPPORTED_ALGORITHM,
  VERIFICATION_FAILED_UNKNOWN_PROVIDER,
  VERIFICATION_FAILED_UNKNOWN_PEPPER_KEY,
  VERIFICATION_FAILED_INVALID_PARAMETERS,
  VERIFICATION_FAILED_PROVIDER_ERROR,
  VERIFICATION_REJECTED_KDF_LIMIT,
  VERIFICATION_DUMMY_PATH,
  /**
   * A refresh token that had already been consumed by a rotation was presented
   * again (JS-SEC-071, CWE-294). The token family is revoked when this is
   * recorded; the perimeter sees only the generic refusal.
   *
   * @since 00.84.00
   */
  REFRESH_TOKEN_REPLAY,
  /**
   * A refresh token was presented for a subject whose account no longer admits
   * a sign-in - disabled, locked, marked compromised, waiting for a password
   * change or reset, or unknown (SB08, CWE-613). The subject's refresh tokens
   * are revoked when this is recorded; the perimeter sees only the generic
   * refusal.
   *
   * @since 00.84.30
   */
  REFRESH_TOKEN_ACCOUNT_INACTIVE,
  /**
   * The walk along a refresh-token family - after a replay or a logout with an
   * already rotated token - could not reach the end of the chain: a successor
   * was missing, the chain was cyclic or longer than the safety bound (SB09,
   * CWE-613, CWE-754). Every refresh token of the subject is revoked when this
   * is recorded, instead of the family alone; the perimeter sees only the
   * generic refusal.
   *
   * @since 00.84.30
   */
  REFRESH_TOKEN_FAMILY_WALK_INCOMPLETE,
  /**
   * A stored password hash whose parameters fall below the active policy's
   * minimum &mdash; but not below the primitive's absolute floor &mdash; was
   * verified successfully (SB24, CWE-703, CWE-440). The outcome itself is a
   * success; this event is raised in addition, through
   * {@code CredentialVerificationObserver.onAuditEvent} and the log key
   * {@code credential/verified-below-policy-minimum}, so the operator can
   * follow the migration. {@code needsRehash} reports the hash as
   * {@code PARAMETERS_OUTDATED}.
   *
   * <p>The event belongs to the verify call, not to a sign-in: every caller
   * of {@code PasswordHashingService.verify} raises it, including the
   * password-history check, which verifies a candidate against retained
   * history entries. A history entry below the minimum that matches the
   * candidate raises the event as well, and since history entries are never
   * rehashed it can recur for the same entry. A migration metric built on this
   * event therefore counts verify calls, not distinct accounts still to be
   * migrated; {@code needsRehash} on the current stored hash is the reliable
   * per-account signal.</p>
   *
   * @since 00.84.30
   */
  VERIFICATION_SUCCEEDED_BELOW_MINIMUM,
  /**
   * A stored password hash was refused because its policy version is newer
   * than the active policy's and the policy refuses such hashes, which is
   * the default ({@code PasswordHashPolicy.rejectNewerPolicyVersions()}, SB25,
   * CWE-693, CWE-703). Typical causes are a rollback of a policy version
   * increment and a node still running the previous policy during a rolling
   * deployment. A dummy KDF runs as for every other refusal, the public
   * outcome stays {@code INVALID_CREDENTIALS}, and the pipeline logs the
   * envelope's and the active policy version at WARN under
   * {@code credential/verification-system-failure}. Until 00.84.30 this case
   * was reported as {@link #VERIFICATION_FAILED_INVALID_PARAMETERS} and could
   * not be told apart from a damaged hash.
   *
   * @since 00.84.30
   */
  VERIFICATION_FAILED_NEWER_POLICY_VERSION,
  /**
   * The pepper source could not compute the pepper tag at the moment, typically
   * because the PKCS#11 token that holds a key in store mode is unreachable,
   * removed or logged out (F26, CWE-703, CWE-636). Nothing was evaluated: the
   * public outcome is {@code TEMPORARILY_UNAVAILABLE}, not
   * {@code INVALID_CREDENTIALS}, so a caller does not record a failed attempt;
   * the pipeline logs it at WARN under
   * {@code credential/verification-system-failure}, at most once per second.
   *
   * @since 00.85.00
   */
  VERIFICATION_FAILED_PEPPER_UNAVAILABLE,
  /**
   * A stored password hash was refused because its provider is not in the
   * active policy's {@code acceptableProviderIds()} (SL030, CWE-684,
   * CWE-1059). The provider may well be registered; the policy no longer
   * accepts it. A dummy KDF runs as for every other refusal, the public outcome
   * stays {@code INVALID_CREDENTIALS}, and the pipeline logs it at WARN under
   * {@code credential/verification-system-failure}. A provider that is not
   * registered at all stays {@link #VERIFICATION_FAILED_UNKNOWN_PROVIDER}.
   * Until 00.86.00 provider acceptance was not enforced.
   *
   * @since 00.87.00
   */
  VERIFICATION_FAILED_PROVIDER_NOT_ACCEPTED,
  /**
   * A stored password hash without a pepper was refused because the active
   * policy requires one ({@code PasswordHashPolicy.pepperRequired()}, SL051,
   * CWE-757, CWE-345). A dummy KDF runs as for every other refusal, the public
   * outcome stays {@code INVALID_CREDENTIALS}, and the pipeline logs it at WARN
   * under {@code credential/verification-system-failure}.
   *
   * @since 00.87.00
   */
  VERIFICATION_FAILED_PEPPER_REQUIRED,
  /**
   * A stored password hash was refused because it names a pepper key id that
   * the active policy's non-empty {@code acceptedPepperKeyIds()} does not list
   * (SL051, CWE-757). A dummy KDF runs as for every other refusal, the public
   * outcome stays {@code INVALID_CREDENTIALS}, and the pipeline logs it at WARN
   * under {@code credential/verification-system-failure}.
   *
   * @since 00.87.00
   */
  VERIFICATION_FAILED_PEPPER_KEY_NOT_ACCEPTED
}
