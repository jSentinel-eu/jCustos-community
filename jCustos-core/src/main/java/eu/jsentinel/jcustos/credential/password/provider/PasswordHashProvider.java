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
package eu.jsentinel.jcustos.credential.password.provider;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.input.PasswordInputViolation;
import eu.jsentinel.jcustos.credential.password.PasswordHashResult;
import eu.jsentinel.jcustos.credential.password.ProviderVerificationResult;
import eu.jsentinel.jcustos.credential.password.RehashReason;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashEnvelope;
import eu.jsentinel.jcustos.credential.password.pepper.PepperReference;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;

import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Service-provider contract for a concrete password hashing
 * implementation.
 *
 * <p>Providers are discovered through Java's {@link java.util.ServiceLoader}
 * or registered explicitly by the bootstrap layer. Phase 1a ships a
 * single PBKDF2 provider in {@code security-core}; the optional
 * {@code security-crypto-bc} module adds Argon2id, bcrypt and scrypt.</p>
 *
 * <p>Providers must <strong>not</strong>:</p>
 * <ul>
 *   <li>change the global JCA provider order through
 *       {@code Security.insertProviderAt} or equivalent;</li>
 *   <li>log password material, derived key material or secret salts;</li>
 *   <li>throw on a genuine credential mismatch &mdash; return
 *       {@link ProviderVerificationResult.NotMatched} instead.</li>
 * </ul>
 *
 * <p>The pepper is threaded through as an {@link Optional}
 * {@link PepperReference}; {@link Optional#empty()} when peppering is off.
 * Since 00.85.00 a reference carries no key bytes, only the
 * {@link PepperReference#mac()} that computes the tag where the key is
 * kept: a provider applies the pepper through
 * {@code PepperApplicator.apply(...)}. {@code PepperApplicator} throws
 * {@code PepperUnavailableException} when the pepper source (a PKCS#11
 * token, say) cannot compute the tag at the moment; a provider must let it
 * pass rather than turn it into a provider error.</p>
 */
public interface PasswordHashProvider {

  /**
   * Logical provider identifier, stable across releases. Stored in the
   * envelope so that verification can resolve the same implementation
   * regardless of the active policy.
   */
  String providerId();

  /**
   * Canonical algorithm identifier this provider handles by default.
   */
  String algorithm();

  /**
   * Returns whether this provider can serve the given combination. The
   * default implementation requires an exact match on both identifiers;
   * providers that handle multiple algorithms or migration aliases
   * override this.
   */
  default boolean supports(String providerId, String algorithm) {
    Objects.requireNonNull(providerId, "providerId");
    Objects.requireNonNull(algorithm, "algorithm");
    return providerId().equals(providerId) && algorithm().equals(algorithm);
  }

  /**
   * Derives a fresh hash for the supplied password under the active
   * policy.
   *
   * @param password   caller-owned character array; the provider
   *                   must <em>not</em> zero or modify it
   * @param policy     active policy from which to read parameters
   * @param pepper     resolved active pepper key, or
   *                   {@link Optional#empty()} when peppering is off;
   *                   the provider applies the pepper as
   *                   {@code HMAC-SHA-256(pepper.key, KDF(password,salt))}
   *                   through {@code PepperApplicator} and writes the
   *                   {@code pepper.keyId} into the envelope
   */
  PasswordHashResult hash(
      char[] password,
      PasswordHashPolicy policy,
      Optional<PepperReference> pepper);

  /**
   * Verifies the supplied password against the parsed envelope.
   *
   * <p>Implementations must use a constant-time comparison and must
   * never throw on a genuine mismatch. Provider-level failures (missing
   * JCA service, unsupported parameter combination) collapse onto
   * {@link ProviderVerificationResult.ProviderError} so the pipeline can
   * keep public messaging generic.</p>
   *
   * @param pepper resolved pepper key matching
   *               {@code envelope.pepperKeyId()}, or
   *               {@link Optional#empty()} when the envelope has no
   *               pepper field
   */
  ProviderVerificationResult verify(
      char[] password,
      PasswordHashEnvelope envelope,
      Optional<PepperReference> pepper);

  /**
   * A rehash this provider requires for a stored envelope whatever the
   * active policy says (JS-SEC-133, CWE-327, CWE-521).
   *
   * <p>The rehash engine compares an envelope with the policy: algorithm,
   * provider, format and policy version, and the policy's default
   * parameters. Some weaknesses are known only to the provider - a bcrypt
   * hash derived without the terminating NUL byte is weak at any cost - and
   * a policy that assembles its defaults by hand does not name them. A
   * provider reports such an envelope here; {@code needsRehash} of the
   * default hashing service then answers {@code Required} with this reason
   * under every policy. Called only for envelopes this provider
   * {@linkplain #supports(String, String) serves}; must not run the KDF and
   * must not throw for a well-formed envelope.
   *
   * @param envelope parsed envelope written by this provider; non-null
   * @return the reason to rehash, or empty when the envelope is current as
   *         far as the provider is concerned (the default)
   * @since 00.84.00
   */
  default Optional<RehashReason> rehashHint(PasswordHashEnvelope envelope) {
    Objects.requireNonNull(envelope, "envelope");
    return Optional.empty();
  }

  /**
   * Whether {@link #hash(char[], PasswordHashPolicy, Optional)} can take
   * {@code password} as it stands (SL032, CWE-203, CWE-755).
   *
   * <p>Some algorithms cannot represent every password: bcrypt takes at most
   * 71 UTF-8 bytes and refuses U+0000 and the empty password, Argon2id refuses
   * an unpaired surrogate, which has no UTF-8 encoding (RF04). Reported only
   * inside {@code hash}, such a refusal surfaced after the current password of
   * a change had been verified - an oracle for that password - and after a
   * reset link had been redeemed, which spent the link. Callers ask here
   * first, before any KDF run; a provider that refuses input in {@code hash}
   * reports the same refusal here and throws a
   * {@link PasswordNotRepresentableException} carrying the same
   * {@link PasswordInputViolation} from {@code hash}.</p>
   *
   * <p>Must be cheap: no KDF, no copy of the password into a {@code String},
   * no dependency on where in the password the offending character sits that
   * a caller could time. Must not throw for a non-null array and must not
   * modify it. The password reaches this method in the form the pipeline
   * hashes, that is after the Unicode normalisation of the input policy.</p>
   *
   * @param password caller-owned character array; not modified
   * @return the structural reason {@code hash} would refuse the password, or
   *         empty when it can be hashed (the default)
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default Optional<PasswordInputViolation> inputViolation(char[] password) {
    Objects.requireNonNull(password, "password");
    return Optional.empty();
  }

  /**
   * Optional resource estimate for the supplied parameter map. Default:
   * {@link ResourceEstimate#UNKNOWN}.
   *
   * <p>Since 00.84.30 the verification pipeline weighs its
   * {@code KdfExecutionLimiter} permit with this estimate (SB21, CWE-400):
   * a memory-hard provider must report the peak memory of one derivation
   * under {@code parameters}, otherwise the limiter cannot bound it. Must
   * not run the KDF; must not throw for parameters that passed the policy's
   * validation.</p>
   */
  default ResourceEstimate resourceEstimate(Map<String, String> parameters) {
    Objects.requireNonNull(parameters, "parameters");
    return ResourceEstimate.UNKNOWN;
  }
}
