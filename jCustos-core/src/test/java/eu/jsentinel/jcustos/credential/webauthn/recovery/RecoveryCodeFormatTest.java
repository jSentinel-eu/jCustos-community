/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 */
package eu.jsentinel.jcustos.credential.webauthn.recovery;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CredentialType;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
import eu.jsentinel.jcustos.credential.password.limiter.KdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pepper.NoOpPepperService;
import eu.jsentinel.jcustos.credential.password.VerificationCostFloor;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.single.TokenFormat;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Optional;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link RecoveryCodeFormat} (S8 of 00.86.00; Architecture 3.2, 6.7): code shape, owner-scoped
 * lookup keys, the {@code RECOVERY_CODE} envelope, lenient reading, one KDF run per check and a
 * dummy KDF run for an unknown selector. Real hashing pipeline with a cheap policy and a
 * counting KDF limiter; no mocks.
 */
@DisplayName("S8 - RecoveryCodeFormat")
class RecoveryCodeFormatTest {

  private static final Pattern DISPLAYED =
      Pattern.compile("[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){3}");
  private static final TokenOwner ALICE = new TokenOwner(TenantId.DEFAULT, "alice");
  private static final TokenOwner BOB = new TokenOwner(TenantId.DEFAULT, "bob");

  private final RecoveryFixture.CountingLimiter kdf = new RecoveryFixture.CountingLimiter();
  private final PasswordHashingService hashing = RecoveryFixture.hashing(kdf);
  private final RecoveryCodeFormat format = new RecoveryCodeFormat(hashing);

  private static String text(SecretValue value) {
    return new String(value.asChars());
  }

  @Test
  @DisplayName("a code has 16 Crockford characters in four groups; the store keeps a RECOVERY_CODE envelope, never the code")
  void mintedShape() {
    TokenFormat.MintedToken minted = format.mint(ALICE);

    String code = text(minted.token());
    assertTrue(DISPLAYED.matcher(code).matches(), code);
    String envelope = new String(minted.verifierDigest(), StandardCharsets.UTF_8);
    assertEquals(CredentialType.RECOVERY_CODE,
        PasswordHashCodec.DEFAULT.decode(envelope).envelope().credentialType());
    assertFalse(envelope.contains(code.replace("-", "")));
    assertFalse(minted.lookupKey().contains(code.substring(0, 4)), "the selector is digested");
    assertEquals(43, minted.lookupKey().length(), "base64url of SHA-256 without padding");
    assertFalse(minted.toString().contains(code));
  }

  @Test
  @DisplayName("the password pipeline never accepts a recovery-code envelope as a password")
  void envelopeIsNoPassword() {
    TokenFormat.MintedToken minted = format.mint(ALICE);
    String envelope = new String(minted.verifierDigest(), StandardCharsets.UTF_8);

    CredentialVerificationResult asPassword =
        hashing.verify(minted.token().asChars(), envelope);

    assertInstanceOf(CredentialVerificationResult.Failed.class, asPassword);
  }

  @Test
  @DisplayName("the lookup key depends on tenant, subject and selector")
  void lookupKeyIsOwnerScoped() {
    assertNotEquals(RecoveryCodeFormat.lookupKeyOf(ALICE, "K7QF"),
        RecoveryCodeFormat.lookupKeyOf(BOB, "K7QF"));
    assertNotEquals(RecoveryCodeFormat.lookupKeyOf(ALICE, "K7QF"),
        RecoveryCodeFormat.lookupKeyOf(new TokenOwner(new TenantId("other"), "alice"), "K7QF"));
    assertNotEquals(RecoveryCodeFormat.lookupKeyOf(ALICE, "K7QF"),
        RecoveryCodeFormat.lookupKeyOf(ALICE, "K7QG"));
    assertEquals(RecoveryCodeFormat.lookupKeyOf(ALICE, "K7QF"),
        RecoveryCodeFormat.lookupKeyOf(ALICE, "K7QF"));
    assertNotEquals(RecoveryCodeFormat.lookupKeyOf(new TokenOwner(TenantId.DEFAULT, "ab"), "cK7Q"),
        RecoveryCodeFormat.lookupKeyOf(new TokenOwner(TenantId.DEFAULT, "abc"), "K7Q"),
        "length-prefixed parts cannot be shifted into each other");
  }

  @Test
  @DisplayName("reading is lenient: case, spaces, hyphens; O reads as 0, I and L as 1")
  void lenientReading() {
    TokenFormat.MintedToken minted = format.mint(ALICE);
    String code = text(minted.token());
    String sloppy = " " + code.toLowerCase().replace("-", "  ").replace('0', 'o')
        .replace('1', 'l') + " ";

    TokenFormat.PresentedToken read =
        format.read(ALICE, SecretValue.ofString(sloppy)).orElseThrow();

    assertEquals(minted.lookupKey(), read.lookupKey());
    assertTrue(format.matches(read, minted.verifierDigest()));
  }

  @Test
  @DisplayName("malformed codes: wrong length, foreign characters, U, overlong input")
  void malformed() {
    for (String bad : new String[]{"", "K7QF-3MXA-PZ9R-TW2", "K7QF-3MXA-PZ9R-TW2HX",
        "K7QF-3MXA-PZ9R-TW2U", "K7QF_3MXA_PZ9R_TW2H", "K7QF-3MXA-PZ9R-TW2Ä",
        "K7QF" + " ".repeat(80) + "3MXAPZ9RTW2H"}) {
      assertEquals(Optional.empty(), format.read(ALICE, SecretValue.ofString(bad)), bad);
    }
  }

  @Test
  @DisplayName("without the owner nothing can be minted or read")
  void ownerIsRequired() {
    assertThrows(UnsupportedOperationException.class, format::mint);
    TokenFormat.MintedToken minted = format.mint(ALICE);
    assertEquals(Optional.empty(), format.read(minted.token()));
  }

  @Test
  @DisplayName("one KDF run per check: for the right code, a wrong code and an unknown selector alike")
  void oneKdfRunPerCheck() {
    TokenFormat.MintedToken minted = format.mint(ALICE);
    TokenFormat.PresentedToken right = format.read(ALICE, minted.token()).orElseThrow();
    TokenFormat.PresentedToken wrong =
        format.read(ALICE, SecretValue.ofString("0000-0000-0000-0000")).orElseThrow();

    int before = kdf.leases.get();
    assertTrue(format.matches(right, minted.verifierDigest()));
    assertEquals(before + 1, kdf.leases.get());
    assertFalse(format.matches(wrong, minted.verifierDigest()));
    assertEquals(before + 2, kdf.leases.get());
    format.absorbUnknown(wrong);
    assertEquals(before + 3, kdf.leases.get(), "the dummy verification is a KDF run too");
  }

  @Test
  @DisplayName("an envelope not labelled RECOVERY_CODE never matches, at the cost of one KDF run")
  void foreignEnvelopeNeverMatches() {
    TokenFormat.MintedToken minted = format.mint(ALICE);
    TokenFormat.PresentedToken right = format.read(ALICE, minted.token()).orElseThrow();
    byte[] password = hashing.hash(minted.token().asChars()).encodedHash()
        .getBytes(StandardCharsets.UTF_8);

    int before = kdf.leases.get();
    assertFalse(format.matches(right, password), "a PASSWORD envelope of the same code");
    assertFalse(format.matches(right, "garbage".getBytes(StandardCharsets.UTF_8)));
    assertFalse(format.matches(right, new byte[0]));
    assertEquals(before + 3, kdf.leases.get());
  }

  @Test
  @DisplayName("a verification the KDF limiter sheds is no mismatch: it throws, for the real and the dummy run")
  void shedVerificationThrows() {
    TokenFormat.MintedToken minted = format.mint(ALICE);
    KdfExecutionLimiter refusing = Optional::empty;
    RecoveryCodeFormat shedding = new RecoveryCodeFormat(PasswordHashingServices.defaults(
        RecoveryFixture.fastPolicy(), refusing, NoOpPepperService.INSTANCE,
        VerificationCostFloor.of(Duration.ofMillis(1))));
    TokenFormat.PresentedToken right = shedding.read(ALICE, minted.token()).orElseThrow();

    assertThrows(CredentialVerificationUnavailableException.class,
        () -> shedding.matches(right, minted.verifierDigest()));
    assertThrows(CredentialVerificationUnavailableException.class,
        () -> shedding.absorbUnknown(right));
  }
}
