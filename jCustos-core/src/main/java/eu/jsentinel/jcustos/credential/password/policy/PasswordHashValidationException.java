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

/**
 * Thrown by {@link PasswordHashValidator} when a structurally well-formed
 * envelope is rejected by the active {@link PasswordHashPolicy}.
 *
 * <p>Validation happens before any KDF is executed; this exception is
 * therefore the gate that prevents
 * {@linkplain java.util.Map parameter}-driven resource exhaustion.</p>
 *
 * <p>Messages remain structural and must not embed envelope payloads,
 * salts, inner-hash material or pepper key identifiers.</p>
 *
 * <p>Since 00.84.30 the class is {@code sealed} rather than {@code final}:
 * its permitted subclasses let the pipeline tell a refused newer policy version
 * ({@link NewerPolicyVersionException}, SB25) and, since 00.87.00, a provider
 * the policy does not accept ({@link ProviderNotAcceptedException}, SL030), a
 * missing required pepper ({@link PepperRequiredException}, SL051) and a pepper
 * key the policy does not accept ({@link PepperKeyNotAcceptedException}, SL051)
 * apart from parameters outside the policy. Code that catches this type catches
 * all of them.</p>
 */
public sealed class PasswordHashValidationException extends RuntimeException
    permits NewerPolicyVersionException, ProviderNotAcceptedException,
    PepperRequiredException, PepperKeyNotAcceptedException {

  public PasswordHashValidationException(String message) {
    super(message);
  }

  public PasswordHashValidationException(String message, Throwable cause) {
    super(message, cause);
  }
}
