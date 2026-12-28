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
package eu.jsentinel.jcustos.authentication.totp;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * The active TOTP credential of one account (00.86.00, T2; TOTP concept A.3): the parameters
 * the authenticator app was set up with, the sealed secret and the last accepted time step.
 *
 * <p>The secret is held only as an {@link EncryptedSecret}, sealed with
 * {@link #associatedData()} - tenant, account and enrolment. A record whose sealed secret was
 * copied from another account, or from an earlier enrolment of the same account, does not open
 * ({@link TotpCipherFailure#UNAUTHENTIC}). A check of an account builds the associated data from
 * the account it checks, with
 * {@link #associatedData(TenantId, SubjectId, TotpCredentialId)}, and refuses a record that
 * names another account: a whole record of another account opens with its own
 * {@link #associatedData()} (SC056, CWE-345).</p>
 *
 * <p>{@link #lastAcceptedStep()} is the replay barrier of {@link TotpVerifier}: a code is
 * accepted only for a later step, and only when {@link TotpCredentialStore#advanceLastStep}
 * stores that step by compare-and-set on {@link #version()}.</p>
 *
 * <p>Immutable. {@link #toString()} names the account and the enrolment, never the sealed
 * bytes (CWE-532).</p>
 *
 * @param tenant           the account's tenant; non-null
 * @param subject          the account; non-null
 * @param credentialId     the enrolment; non-null
 * @param algorithm        the HMAC function; non-null
 * @param digits           the length of a code, as {@link TotpParameters} allows it
 * @param period           the time step, as {@link TotpParameters} allows it; non-null
 * @param sealed           the sealed secret; non-null
 * @param lastAcceptedStep the last accepted step, or {@link TotpVerifier#NO_ACCEPTED_STEP}
 * @param createdAt        when the enrolment was activated; non-null
 * @param lastUsedAt       when a code was last accepted after the activation; non-null
 * @param version          version for compare-and-set; at least 0
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record TotpCredentialRecord(TenantId tenant,
                                   SubjectId subject,
                                   TotpCredentialId credentialId,
                                   TotpAlgorithm algorithm,
                                   int digits,
                                   Duration period,
                                   EncryptedSecret sealed,
                                   long lastAcceptedStep,
                                   Instant createdAt,
                                   Optional<Instant> lastUsedAt,
                                   long version) {

  /** Domain label in front of the associated data; a new layout gets a new label. */
  private static final byte[] DOMAIN =
      "jcustos/totp-credential/v1".getBytes(StandardCharsets.US_ASCII);

  /**
   * Validates the components.
   *
   * @throws IllegalArgumentException for parameters {@link TotpParameters} refuses, a step below
   *                                  {@link TotpVerifier#NO_ACCEPTED_STEP} or a negative version
   */
  public TotpCredentialRecord {
    Objects.requireNonNull(tenant, "tenant");
    Objects.requireNonNull(subject, "subject");
    Objects.requireNonNull(credentialId, "credentialId");
    Objects.requireNonNull(sealed, "sealed");
    Objects.requireNonNull(createdAt, "createdAt");
    Objects.requireNonNull(lastUsedAt, "lastUsedAt");
    new TotpParameters(algorithm, digits, period, 0); // validates algorithm, digits and period
    if (lastAcceptedStep < TotpVerifier.NO_ACCEPTED_STEP) {
      throw new IllegalArgumentException("lastAcceptedStep must be "
          + TotpVerifier.NO_ACCEPTED_STEP + " or greater, was " + lastAcceptedStep);
    }
    if (version < 0) {
      throw new IllegalArgumentException("version must be >= 0, was " + version);
    }
  }

  /**
   * The record of a freshly activated enrolment: version 0, never used since.
   *
   * @param tenant           the tenant; non-null
   * @param subject          the account; non-null
   * @param credentialId     the enrolment; non-null
   * @param parameters       the parameters of the enrolment (the window is not stored); non-null
   * @param sealed           the secret, sealed with
   *                         {@link #associatedData(TenantId, SubjectId, TotpCredentialId)}
   * @param lastAcceptedStep the step of the code that confirmed the enrolment, or
   *                         {@link TotpVerifier#NO_ACCEPTED_STEP}
   * @param createdAt        the activation time; non-null
   * @return the record
   */
  public static TotpCredentialRecord activated(TenantId tenant, SubjectId subject,
                                               TotpCredentialId credentialId,
                                               TotpParameters parameters, EncryptedSecret sealed,
                                               long lastAcceptedStep, Instant createdAt) {
    Objects.requireNonNull(parameters, "parameters");
    return new TotpCredentialRecord(tenant, subject, credentialId, parameters.algorithm(),
        parameters.digits(), parameters.period(), sealed, lastAcceptedStep, createdAt,
        Optional.empty(), 0L);
  }

  /**
   * The parameters of a check of this credential.
   *
   * @param window the tolerance window of the check: 0 or {@value TotpParameters#MAX_WINDOW}
   * @return the parameters
   */
  public TotpParameters parameters(int window) {
    return new TotpParameters(algorithm, digits, period, window);
  }

  /**
   * The associated data of the record's own identity. Only for sealing the record's own secret,
   * never for the check of a looked-up account: such a check passes the account it checks to
   * {@link #associatedData(TenantId, SubjectId, TotpCredentialId)}, so that a record stored under
   * the wrong account does not open (SC056, CWE-345).
   *
   * @return the associated data the secret of this record is sealed with
   */
  public byte[] associatedData() {
    return associatedData(tenant, subject, credentialId);
  }

  /**
   * The associated data a TOTP secret is sealed with: a domain label, then tenant, account and
   * enrolment, each as UTF-8 with a four-byte length in front, so that no two different
   * triples give the same bytes. The enrolment id is new for every enrolment, which makes it the
   * generation of the account's credential.
   *
   * @param tenant       the tenant; non-null
   * @param subject      the account; non-null
   * @param credentialId the enrolment; non-null
   * @return the bytes; a new array on every call
   */
  public static byte[] associatedData(TenantId tenant, SubjectId subject,
                                      TotpCredentialId credentialId) {
    Objects.requireNonNull(tenant, "tenant");
    Objects.requireNonNull(subject, "subject");
    Objects.requireNonNull(credentialId, "credentialId");
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.writeBytes(DOMAIN);
    for (String part : new String[] {tenant.value(), subject.value(), credentialId.value()}) {
      byte[] bytes = part.getBytes(StandardCharsets.UTF_8);
      out.write(bytes.length >>> 24);
      out.write(bytes.length >>> 16);
      out.write(bytes.length >>> 8);
      out.write(bytes.length);
      out.writeBytes(bytes);
    }
    return out.toByteArray();
  }

  /**
   * The successor after an accepted code: the new last accepted step, the time of use, the
   * version increased by one.
   *
   * @param step   the step of the accepted code; greater than {@link #lastAcceptedStep()}
   * @param usedAt when the code was accepted; non-null
   * @return the copy
   * @throws IllegalArgumentException when {@code step} is not greater than the stored step
   */
  public TotpCredentialRecord withAcceptedStep(long step, Instant usedAt) {
    Objects.requireNonNull(usedAt, "usedAt");
    if (step <= lastAcceptedStep) {
      throw new IllegalArgumentException("the accepted step must be greater than "
          + lastAcceptedStep + ", was " + step);
    }
    return new TotpCredentialRecord(tenant, subject, credentialId, algorithm, digits, period,
        sealed, step, createdAt, Optional.of(usedAt), version + 1);
  }

  /**
   * The successor with the secret sealed again, typically with the active key after a rotation;
   * the version increases by one.
   *
   * @param resealed the secret sealed again with {@link #associatedData()}; non-null
   * @return the copy
   */
  public TotpCredentialRecord withSealed(EncryptedSecret resealed) {
    return new TotpCredentialRecord(tenant, subject, credentialId, algorithm, digits, period,
        Objects.requireNonNull(resealed, "resealed"), lastAcceptedStep, createdAt, lastUsedAt,
        version + 1);
  }

  /**
   * Whether {@code other} is the same enrolment of the same account.
   *
   * @param other the record to compare with; non-null
   * @return {@code true} when tenant, account and enrolment id are equal
   */
  public boolean sameCredential(TotpCredentialRecord other) {
    Objects.requireNonNull(other, "other");
    return tenant.equals(other.tenant) && subject.equals(other.subject)
        && credentialId.equals(other.credentialId);
  }

  @Override
  public String toString() {
    return "TotpCredentialRecord[tenant=" + tenant.value() + ", subject=" + subject.value()
        + ", credentialId=" + credentialId.value() + ", algorithm=" + algorithm + ", digits="
        + digits + ", period=" + period + ", sealed=<keyId " + sealed.keyId()
        + ">, lastAcceptedStep=" + lastAcceptedStep + ", createdAt=" + createdAt
        + ", lastUsedAt=" + lastUsedAt.map(Instant::toString).orElse("<never>") + ", version="
        + version + "]";
  }
}
