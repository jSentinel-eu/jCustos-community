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
package eu.jsentinel.jcustos.credential.change;

import eu.jsentinel.jcustos.credential.secret.SecretValue;

import java.util.Objects;

/**
 * Input to {@link PasswordChangeService#change}.
 *
 * <p>The two {@link SecretValue}s are owned by the caller and are
 * <em>not</em> destroyed by the service. Wrap the call in a
 * try-with-resources block when possible.</p>
 *
 * <p><strong>Where the user name comes from (SL046).</strong> Take
 * {@code username} from the authenticated server-side session, never from the
 * request body. A change endpoint that accepts the name from the request lets
 * every caller guess the current password of any account; the throttle of
 * {@link PasswordChangeService#withAbuseDetection} then limits the guesses
 * but cannot stop them.</p>
 *
 * @param username        the user whose credential is being changed; from the
 *                        authenticated session
 * @param currentPassword the present-day password — required for the
 *                        explicit re-authentication step (CWE-620)
 * @param newPassword     the proposed new password
 */
public record PasswordChangeCommand(
    String username,
    SecretValue currentPassword,
    SecretValue newPassword
) {

  public PasswordChangeCommand {
    Objects.requireNonNull(username, "username");
    if (username.isBlank()) {
      throw new IllegalArgumentException("username must not be blank");
    }
    Objects.requireNonNull(currentPassword, "currentPassword");
    Objects.requireNonNull(newPassword, "newPassword");
  }
}
