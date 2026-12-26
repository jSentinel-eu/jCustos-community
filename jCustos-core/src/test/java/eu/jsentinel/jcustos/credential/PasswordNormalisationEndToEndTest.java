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
package eu.jsentinel.jcustos.credential;

import eu.jsentinel.jcustos.credential.change.PasswordChangeCommand;
import eu.jsentinel.jcustos.credential.change.PasswordChangeResult;
import eu.jsentinel.jcustos.credential.change.PasswordChangeService;
import eu.jsentinel.jcustos.credential.input.PasswordInputViolation;
import eu.jsentinel.jcustos.credential.reset.PasswordResetConsumeResult;
import eu.jsentinel.jcustos.credential.reset.PasswordResetService;
import eu.jsentinel.jcustos.credential.reset.ResetTokenCreationResult;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.text.Normalizer;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL045 (CWE-176) and SL047 (CWE-521) through the password change and reset:
 * real in-memory credential and reset-token stores, the real default hashing
 * pipeline (PBKDF2 at test cost) and {@code PasswordInputPolicy.defaults()}.
 */
@DisplayName("SL045, SL047 - change and reset normalise and measure new passwords")
class PasswordNormalisationEndToEndTest {

  private static final String CURRENT = "correct horse battery";
  private static final String COMPOSED = Normalizer.normalize("Passwörd-2026", Normalizer.Form.NFC);
  private static final String DECOMPOSED =
      Normalizer.normalize("Passwörd-2026", Normalizer.Form.NFD);
  /** U+1F600 GRINNING FACE, two UTF-16 units. */
  private static final String EMOJI = Character.toString(0x1F600);

  private final CredentialTestKit kit = new CredentialTestKit();

  private PasswordChangeService change() {
    return new PasswordChangeService(kit.credentials, kit.hashing, kit.validator, kit.inputPolicy,
        kit.lifecycle(), kit.clock).withAuditService(kit.audit);
  }

  private PasswordResetService reset() {
    return new PasswordResetService(kit.credentials, kit.resetTokens, kit.digests, kit.hashing,
        kit.validator, kit.inputPolicy, kit.lifecycle(), kit.clock, kit.audit);
  }

  private static PasswordChangeCommand command(String current, String next) {
    return new PasswordChangeCommand(
        "alice", SecretValue.ofString(current), SecretValue.ofString(next));
  }

  private String stored() {
    return kit.credentials.findByUsername("alice").orElseThrow().encodedHash();
  }

  @Test
  @DisplayName("SL045: a password changed in NFD signs in with NFC")
  void changedInNfdVerifiesInNfc() {
    kit.register("alice", CURRENT, CredentialStatus.ACTIVE);

    assertInstanceOf(PasswordChangeResult.Succeeded.class,
        change().change(command(CURRENT, DECOMPOSED)));

    assertTrue(kit.passwordIs("alice", COMPOSED));
    assertTrue(kit.passwordIs("alice", DECOMPOSED));
  }

  @Test
  @DisplayName("SL045, SB22: the other spelling of the current password is the same secret")
  void otherSpellingIsSameAsCurrent() {
    kit.register("alice", COMPOSED, CredentialStatus.ACTIVE);
    String before = stored();

    PasswordChangeResult result = change().change(command(COMPOSED, DECOMPOSED));

    assertEquals(PasswordInputViolation.SAME_AS_CURRENT,
        assertInstanceOf(PasswordChangeResult.NewPasswordRejected.class, result).violation());
    assertEquals(before, stored());
  }

  @Test
  @DisplayName("SL045: a password reset in NFC signs in with NFD")
  void resetInNfcVerifiesInNfd() {
    kit.register("alice", CURRENT, CredentialStatus.ACTIVE);
    PasswordResetService service = reset();
    String link = assertInstanceOf(ResetTokenCreationResult.Created.class,
        service.issue("alice", Duration.ofMinutes(15))).token().encode();

    assertInstanceOf(PasswordResetConsumeResult.Succeeded.class,
        service.consume(link, SecretValue.ofString(COMPOSED)));

    assertTrue(kit.passwordIs("alice", DECOMPOSED));
  }

  @Test
  @DisplayName("SL047: four emoji and eleven ASCII characters are TOO_SHORT for the defaults; nothing written")
  void defaultMinimumIsTwelveCodePoints() {
    kit.register("alice", CURRENT, CredentialStatus.ACTIVE);
    String before = stored();

    for (String tooShort : new String[] {EMOJI.repeat(4), "abcdefghijk"}) {
      PasswordChangeResult result = change().change(command(CURRENT, tooShort));
      assertEquals(PasswordInputViolation.TOO_SHORT,
          assertInstanceOf(PasswordChangeResult.NewPasswordRejected.class, result).violation());
      assertEquals(before, stored());
    }
    assertInstanceOf(PasswordChangeResult.Succeeded.class,
        change().change(command(CURRENT, "abcdefghijkl")));
  }
}
