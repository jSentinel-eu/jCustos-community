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

/**
 * Coarse resource estimate produced by a {@link PasswordHashProvider}
 * for a given parameter set.
 *
 * <p>The verification pipeline ({@code DefaultPasswordHashingService})
 * hands the estimate of the derivation it is about to run to
 * {@code KdfExecutionLimiter.acquire(ResourceEstimate)}; a memory-aware
 * limiter such as {@code SemaphoreKdfExecutionLimiter} weighs the permit by
 * {@link #estimatedMemoryBytes()} and so bounds the working memory of all
 * concurrent derivations (SB21, CWE-400, CWE-770). The memory-hard
 * providers (Argon2id, scrypt) report their memory; providers whose memory
 * use is negligible (PBKDF2, bcrypt) may return {@link #UNKNOWN}, which the
 * limiter weighs as one MiB. Until 00.84.30 no caller read the estimate.</p>
 *
 * @param estimatedCpuTimeMicros approximate wall time the verification
 *                               will spend in the KDF
 * @param estimatedMemoryBytes   approximate peak memory the KDF holds
 *                               at once
 */
public record ResourceEstimate(
    long estimatedCpuTimeMicros,
    long estimatedMemoryBytes
) {

  public static final ResourceEstimate UNKNOWN = new ResourceEstimate(0L, 0L);

  public ResourceEstimate {
    if (estimatedCpuTimeMicros < 0L) {
      throw new IllegalArgumentException(
          "estimatedCpuTimeMicros must be >= 0");
    }
    if (estimatedMemoryBytes < 0L) {
      throw new IllegalArgumentException(
          "estimatedMemoryBytes must be >= 0");
    }
  }
}
