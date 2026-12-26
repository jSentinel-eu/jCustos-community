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
package eu.jsentinel.jcustos.credential.password;

import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.credential.input.PasswordInputPolicy;
import eu.jsentinel.jcustos.credential.password.limiter.KdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.provider.ResourceEstimate;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.text.Normalizer;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/**
 * SL045 (CWE-176): the default hashing service hashes and verifies the
 * normalised form of a password, keeps hashes derived from the form as entered
 * verifying, and reports them once for a rewrite (decision SL045-D2). Real
 * PBKDF2 at test cost, no mock library.
 */
@DisplayName("SL045 - the hashing pipeline normalises passwords")
class PasswordNormalisationPipelineTest {

  /** {@code Passwörd-2026} with the precomposed {@code ö} (U+00F6). */
  private static final String COMPOSED = Normalizer.normalize("Passwörd-2026", Normalizer.Form.NFC);
  /** The same password with {@code o} and U+0308 COMBINING DIAERESIS. */
  private static final String DECOMPOSED =
      Normalizer.normalize("Passwörd-2026", Normalizer.Form.NFD);

  private static final PasswordInputPolicy AS_ENTERED = new PasswordInputPolicy(
      12, 1024, false, Normalizer.Form.NFKC, false);

  /** A real limiter that grants every permit and records its weight. */
  private static final class RecordingLimiter implements KdfExecutionLimiter {
    final List<ResourceEstimate> estimates = new ArrayList<>();

    @Override
    public Optional<Lease> acquire() {
      return acquire(ResourceEstimate.UNKNOWN);
    }

    @Override
    public Optional<Lease> acquire(ResourceEstimate estimate) {
      estimates.add(estimate);
      return Optional.of(() -> { });
    }
  }

  private final CountingPasswordHashProvider provider = new CountingPasswordHashProvider(false);
  private final RecordingLimiter limiter = new RecordingLimiter();
  private final DefaultPasswordHashingService service = provider.pipeline(limiter);

  @Test
  @DisplayName("precondition: the two spellings differ in their code units")
  void spellingsDiffer() {
    assertNotEquals(COMPOSED, DECOMPOSED);
  }

  @Test
  @DisplayName("set in NFC, verified in NFD - and the other way round")
  void equivalentSpellingsVerify() {
    String composedHash = service.hash(COMPOSED.toCharArray()).encodedHash();
    assertInstanceOf(CredentialVerificationResult.Verified.class,
        service.verify(DECOMPOSED.toCharArray(), composedHash));
    String decomposedHash = service.hash(DECOMPOSED.toCharArray()).encodedHash();
    assertInstanceOf(CredentialVerificationResult.Verified.class,
        service.verify(COMPOSED.toCharArray(), decomposedHash));
  }

  @Test
  @DisplayName("the full-width spelling verifies as its ASCII form under NFKC")
  void fullWidthVerifiesAsAscii() {
    String hash = service.hash("admin-2026-long-pass".toCharArray()).encodedHash();
    assertInstanceOf(CredentialVerificationResult.Verified.class,
        service.verify("ａｄｍｉｎ-2026-long-pass".toCharArray(), hash));
  }

  @Test
  @DisplayName("with normalisation switched off the spellings stay different passwords")
  void switchIsEffective() {
    DefaultPasswordHashingService asEntered = service.withInputPolicy(AS_ENTERED);
    String composedHash = asEntered.hash(COMPOSED.toCharArray()).encodedHash();
    CredentialVerificationResult.Failed failed = assertInstanceOf(
        CredentialVerificationResult.Failed.class,
        asEntered.verify(DECOMPOSED.toCharArray(), composedHash));
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_MISMATCH,
        failed.internalAuditEventType());
  }

  @Test
  @DisplayName("SL045-D2: a hash of the form as entered verifies, asks once for a rewrite, then both spellings verify")
  void legacyHashIsMigrated() {
    // as every pipeline up to 00.86.00 wrote it: from the decomposed form as entered
    String legacy = service.withInputPolicy(AS_ENTERED)
        .hash(DECOMPOSED.toCharArray()).encodedHash();
    assertInstanceOf(CredentialVerificationResult.Verified.class,
        service.verify(DECOMPOSED.toCharArray(), legacy));

    RehashDecision.Required required =
        assertInstanceOf(RehashDecision.Required.class, service.needsRehash(legacy));
    assertEquals(RehashReason.INPUT_NOT_NORMALISED, required.reason());
    assertInstanceOf(RehashDecision.NotRequired.class, service.needsRehash(legacy),
        "the signal is given once");

    String rewritten = service.hash(DECOMPOSED.toCharArray()).encodedHash();
    assertInstanceOf(CredentialVerificationResult.Verified.class,
        service.verify(COMPOSED.toCharArray(), rewritten));
    assertInstanceOf(CredentialVerificationResult.Verified.class,
        service.verify(DECOMPOSED.toCharArray(), rewritten));
    assertInstanceOf(RehashDecision.NotRequired.class, service.needsRehash(rewritten));
  }

  @Test
  @DisplayName("a hash that verified in the normalised form is not reported for a rewrite")
  void normalisedMatchNeedsNoRewrite() {
    String hash = service.hash(COMPOSED.toCharArray()).encodedHash();
    assertInstanceOf(CredentialVerificationResult.Verified.class,
        service.verify(DECOMPOSED.toCharArray(), hash));
    assertInstanceOf(RehashDecision.NotRequired.class, service.needsRehash(hash));
  }

  @Test
  @DisplayName("an ASCII password costs one derivation and one plain permit, as before")
  void asciiCostsOneDerivation() {
    String hash = service.hash("correct horse battery".toCharArray()).encodedHash();
    provider.reset();
    limiter.estimates.clear();

    service.verify("correct horse battery".toCharArray(), hash);

    assertEquals(1, provider.derivations());
    assertEquals(CountingPasswordHashProvider.ESTIMATED_CPU_MICROS,
        limiter.estimates.getFirst().estimatedCpuTimeMicros());
  }

  @Test
  @DisplayName("SL045-D2: two forms run two derivations under one permit of twice the weight, the normalised first")
  void twoFormsRunUnderOnePermit() {
    String hash = service.hash(COMPOSED.toCharArray()).encodedHash();
    provider.reset();
    limiter.estimates.clear();

    service.verify(DECOMPOSED.toCharArray(), hash);

    assertEquals(2, provider.derivations(), "both forms always run");
    assertEquals(List.of(COMPOSED, DECOMPOSED), provider.verifiedCandidates());
    assertEquals(1, limiter.estimates.size(), "one permit");
    assertEquals(2 * CountingPasswordHashProvider.ESTIMATED_CPU_MICROS,
        limiter.estimates.getFirst().estimatedCpuTimeMicros());
  }

  @Test
  @DisplayName("a wrong password with two forms is one mismatch, at the cost of a right one")
  void wrongPasswordIsOneMismatch() {
    String hash = service.hash(COMPOSED.toCharArray()).encodedHash();
    provider.reset();

    CredentialVerificationResult.Failed failed = assertInstanceOf(
        CredentialVerificationResult.Failed.class,
        service.verify(Normalizer.normalize("Passwörd-2027", Normalizer.Form.NFD).toCharArray(),
            hash));

    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_MISMATCH,
        failed.internalAuditEventType());
    assertEquals(2, provider.derivations());
  }

  @Test
  @DisplayName("CWE-208: unknown user and damaged hash cost two dummy derivations for a password with two forms")
  void dummyPathsRunTwice() {
    provider.reset();
    limiter.estimates.clear();
    service.verifyAgainstNothing(DECOMPOSED.toCharArray());
    assertEquals(2, provider.derivations());
    assertEquals(2 * CountingPasswordHashProvider.ESTIMATED_CPU_MICROS,
        limiter.estimates.getFirst().estimatedCpuTimeMicros());

    provider.reset();
    service.verify(DECOMPOSED.toCharArray(), "not-an-envelope");
    assertEquals(2, provider.derivations());

    provider.reset();
    service.verifyAgainstNothing("correct horse battery".toCharArray());
    assertEquals(1, provider.derivations());
  }

  @Test
  @DisplayName("the new hash is derived from the normalised form")
  void hashUsesNormalisedForm() {
    String hash = service.hash(DECOMPOSED.toCharArray()).encodedHash();
    assertInstanceOf(CredentialVerificationResult.Verified.class,
        service.withInputPolicy(AS_ENTERED).verify(COMPOSED.toCharArray(), hash));
  }
}
