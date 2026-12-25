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
package eu.jsentinel.jcustos.credential.password.dummy;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.password.pepper.PepperReference;
import eu.jsentinel.jcustos.credential.password.pepper.PepperUnavailableException;

import java.util.Optional;

/**
 * Performs a comparable KDF run when the verification pipeline cannot
 * proceed against the supplied envelope (unknown user, malformed
 * envelope, missing provider, unknown pepper key).
 *
 * <p>The dummy path serves three goals simultaneously:</p>
 * <ul>
 *   <li>flatten the observable timing between &quot;user exists&quot;
 *       and &quot;user does not exist&quot; (CWE-208);</li>
 *   <li>flatten the observable behaviour between healthy and corrupted
 *       envelopes (CWE-203);</li>
 *   <li>consume the same {@code KdfExecutionLimiter} permit class that
 *       a real verification would have consumed, so a flood of unknown
 *       users still pressures the limiter equally (CWE-307).</li>
 * </ul>
 *
 * <p><strong>The pepper is part of the profile (SC006, CWE-204, CWE-208,
 * since 00.87.00).</strong> A real verification of a peppered hash asks the
 * pepper source for the HMAC tag; on a PKCS#11 token, an HSM or a KMS that
 * costs a round trip and can fail. The pipeline therefore hands the dummy
 * path the reference of the active pepper key through
 * {@link #runDummyKdf(char[], DummyVerificationContext, Optional)}, so an
 * unknown user pays the same round trip and meets the same outage as an
 * existing one. An implementation that only overrides the two-argument
 * method keeps working: the pipeline then asks the source for one tag
 * itself.</p>
 */
public interface DummyVerificationService {

  /**
   * Executes a single dummy KDF against a stored dummy envelope built
   * under the active policy. Returns nothing meaningful; the caller
   * already knows the verification failed.
   *
   * <p>Implementations must not throw on missing providers &mdash; they
   * must fall back to the policy's default dummy provider so the dummy
   * path remains uniform across failure types.</p>
   */
  void runDummyKdf(char[] password, DummyVerificationContext context);

  /**
   * Executes a single dummy KDF and, when {@code pepper} is present, lets the
   * pepper source compute the tag over its output through the reference, as
   * a real verification of a peppered hash does (SC006). The result is
   * discarded.
   *
   * <p>Implementations must not throw on missing providers, as for
   * {@link #runDummyKdf(char[], DummyVerificationContext)}; they may let
   * {@link PepperUnavailableException} through, which the pipeline answers
   * as an unavailable pepper source. The default implementation ignores
   * {@code pepper} and calls the two-argument method; the pipeline then asks
   * the source for the tag itself, so the dependency on the pepper source is
   * kept for implementations written before 00.87.00.</p>
   *
   * @param password the supplied password; non-null
   * @param context  why the dummy path runs; non-null
   * @param pepper   the reference of the active pepper key, empty without a pepper
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default void runDummyKdf(char[] password, DummyVerificationContext context,
                           Optional<PepperReference> pepper) {
    runDummyKdf(password, context);
  }
}
