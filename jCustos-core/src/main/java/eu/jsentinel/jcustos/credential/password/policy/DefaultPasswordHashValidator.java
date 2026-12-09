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
package eu.jsentinel.jcustos.credential.password.policy;

import eu.jsentinel.jcustos.credential.CredentialType;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashEnvelope;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashFormatVersion;

import java.util.Map;
import java.util.Objects;

/**
 * Reference {@link PasswordHashValidator}.
 *
 * <p>Performs the generic, adapter-neutral envelope checks (credential
 * type, format version, algorithm and provider acceptance), then
 * delegates to the algorithm-specific
 * {@link PasswordHashParameterValidator} for parameter bounds.</p>
 *
 * <p><strong>Stored envelopes below the minimum (SB24, CWE-703, CWE-440,
 * since 00.84.30).</strong> The envelopes this class validates are stored
 * hashes on their way to verification, so it calls
 * {@link PasswordHashParameterValidator#validateStored(Map, Map, Map)}: upper
 * bounds, structure and the primitive's absolute floor stay hard rejections,
 * a cost parameter below the policy's minimum does not. Such an envelope
 * verifies, {@link #meetsPolicyMinimum(PasswordHashEnvelope,
 * PasswordHashPolicy)} answers {@code false}, and the pipeline reports it for
 * a rehash. A policy with {@link PasswordHashPolicy#rejectBelowMinimumOnVerify()}
 * keeps the strict check. Until 00.84.30 the strict check applied to every
 * stored envelope, so the migration that R044 (00.75.20) promised for hashes
 * below its raised floors never took place: those accounts were refused as if
 * the password were wrong.</p>
 *
 * <p><strong>Envelopes of a newer policy version (SB25, CWE-693, CWE-703,
 * since 00.84.30).</strong> An envelope whose policy version is higher than
 * the active policy's is refused by default, as before, but now with a
 * {@link NewerPolicyVersionException} so that the pipeline can tell it apart
 * from a damaged hash. A policy whose
 * {@link PasswordHashPolicy#rejectNewerPolicyVersions()} returns
 * {@code false} validates it like any other: it verifies when its algorithm
 * is acceptable and its parameters lie within the active bounds, and a single
 * version is refused through {@link PasswordHashPolicy#rejectedPolicyVersions()}.
 * Without that switch, rolling back a policy version increment, or a node
 * still running the previous policy during a rolling deployment, rejects
 * every account rehashed in the meantime.</p>
 */
public final class DefaultPasswordHashValidator implements PasswordHashValidator {

  private final PasswordHashParameterValidatorRegistry registry;

  public DefaultPasswordHashValidator(
      PasswordHashParameterValidatorRegistry registry) {
    this.registry = Objects.requireNonNull(registry, "registry");
  }

  @Override
  public ValidatedPasswordHash validate(
      PasswordHashEnvelope envelope,
      PasswordHashPolicy policy) {
    Objects.requireNonNull(envelope, "envelope");
    Objects.requireNonNull(policy, "policy");

    if (envelope.credentialType() != CredentialType.PASSWORD) {
      throw new PasswordHashValidationException(
          "credential type not supported in Phase 1a");
    }

    PasswordHashFormatVersion preferred = policy.preferredFormatVersion();
    if (envelope.formatVersion().wireValue() > preferred.wireValue()) {
      throw new PasswordHashValidationException(
          "envelope format version is newer than the active policy supports");
    }
    if (policy.rejectedFormatVersions()
        .contains(envelope.formatVersion().wireValue())) {
      throw new PasswordHashValidationException(
          "envelope format version is explicitly rejected by the active policy");
    }
    if (policy.rejectedPolicyVersions().contains(envelope.policyVersion())) {
      throw new PasswordHashValidationException(
          "envelope policy version is explicitly rejected by the active policy");
    }

    if (!policy.isAlgorithmAcceptable(envelope.algorithm())) {
      throw new PasswordHashValidationException(
          "algorithm is not acceptable under the active policy");
    }
    // Provider acceptability is NOT a verification gate: an old envelope
    // pinned to a provider that is still registered must remain
    // verifiable so the user can log in and the pipeline can rehash to
    // the active policy's preferred provider. Whether the provider is
    // still preferred is decided by the rehash engine, not here.
    // SB25: a newer label is refused by default, as before, but with its own
    // exception. A policy that opts out leaves the protection to the
    // algorithm and parameter checks, so a rollback or a rolling deployment
    // does not lock out rehashed users.
    if (envelope.policyVersion() > policy.policyVersion()
        && policy.rejectNewerPolicyVersions()) {
      throw new NewerPolicyVersionException(
          envelope.policyVersion(), policy.policyVersion());
    }

    PasswordHashParameterValidator paramValidator = registry
        .lookup(envelope.algorithm())
        .orElseThrow(() -> new PasswordHashValidationException(
            "no parameter validator registered for algorithm"));

    Map<String, String> min = policy.minimumParameters(envelope.algorithm());
    Map<String, String> max = policy.maximumParameters(envelope.algorithm());
    if (policy.rejectBelowMinimumOnVerify()) {
      paramValidator.validate(envelope.parameters(), min, max);
    } else {
      paramValidator.validateStored(envelope.parameters(), min, max);
    }

    return new ValidatedPasswordHash(envelope, policy);
  }

  /**
   * {@inheritDoc}
   *
   * <p>Runs the strict
   * {@link PasswordHashParameterValidator#validate(Map, Map, Map)} of the
   * envelope's algorithm; no KDF runs. An algorithm without a registered
   * parameter validator or without bounds in the policy counts as below the
   * minimum.</p>
   *
   * @since 00.84.30
   */
  @Override
  public boolean meetsPolicyMinimum(
      PasswordHashEnvelope envelope,
      PasswordHashPolicy policy) {
    Objects.requireNonNull(envelope, "envelope");
    Objects.requireNonNull(policy, "policy");
    try {
      PasswordHashParameterValidator paramValidator = registry
          .lookup(envelope.algorithm())
          .orElseThrow(() -> new PasswordHashValidationException(
              "no parameter validator registered for algorithm"));
      paramValidator.validate(envelope.parameters(),
          policy.minimumParameters(envelope.algorithm()),
          policy.maximumParameters(envelope.algorithm()));
      return true;
    } catch (PasswordHashValidationException belowMinimum) {
      return false;
    }
  }
}
