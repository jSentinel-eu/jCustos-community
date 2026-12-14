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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * Discriminating metadatum for the credential subsystem introduced with
 * version {@code 00.71.00}.
 *
 * <p>The password pipeline accepts only {@link #PASSWORD}: the password hash
 * validator refuses an envelope of any other type, so a hash written for
 * another purpose never verifies as a password. Other credential shapes
 * (WebAuthn, TOTP, API tokens, remember-me cookies) are modelled through
 * dedicated services and are not routed through the password hashing
 * pipeline.</p>
 *
 * <p><strong>Compatibility (00.86.00):</strong> {@link #WEBAUTHN} and
 * {@link #RECOVERY_CODE} were added. A reader older than 00.86.00 refuses an
 * envelope that names an unknown type, so rolling back makes the recovery
 * codes unreadable; passwords are not affected, because their envelopes keep
 * {@link #PASSWORD}. Code that switches over this type exhaustively has to
 * handle the new values. {@link #EMERGENCY_PUK} followed with the emergency
 * access of 00.86.00 (S12) under the same terms.</p>
 */
public enum CredentialType {
  /** A password, hashed through the password pipeline. */
  PASSWORD,
  /**
   * A WebAuthn credential (security key or passkey). Labels records only: the
   * server keeps the public key, never a hash, so no envelope carries this type;
   * {@link eu.jsentinel.jcustos.credential.password.envelope.PasswordHashEnvelope}
   * refuses it (Architecture 2.2 of 00.86.00).
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  WEBAUTHN,
  /**
   * A recovery code. Labels the KDF hashes of recovery codes in a
   * {@link eu.jsentinel.jcustos.credential.password.envelope.PasswordHashEnvelope};
   * such envelopes live only in the recovery-code store, never in the
   * credential store (Architecture 2.2 of 00.86.00).
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  RECOVERY_CODE,
  /**
   * The PUK of the emergency access for the last administrator. Labels its KDF
   * hash in a
   * {@link eu.jsentinel.jcustos.credential.password.envelope.PasswordHashEnvelope};
   * such an envelope lives only in the
   * {@link eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyAccessStore},
   * never in the credential store, so it never verifies as a password or a
   * recovery code (Architecture-WebAuthn 8 of 00.86.00).
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  EMERGENCY_PUK
}
