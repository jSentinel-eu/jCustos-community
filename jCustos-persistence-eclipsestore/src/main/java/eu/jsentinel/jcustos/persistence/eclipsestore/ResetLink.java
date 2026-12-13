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
package eu.jsentinel.jcustos.persistence.eclipsestore;

import eu.jsentinel.jcustos.credential.reset.ResetTokenRecord;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStatus;
import eu.jsentinel.jcustos.credential.token.TokenDigestRecord;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenRecord;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;

import java.time.Instant;
import java.util.Objects;

/**
 * A link of the "forgot password" flow of the credential store (family A,
 * {@code credential.reset}) as it is stored in the single-use table of the purpose
 * {@link TokenPurpose#PASSWORD_RESET} (ER07-B.3). It carries the single-use state the table
 * works with and, next to it, the {@link ResetTokenStatus} of the {@code ResetTokenStore}
 * interface, which tells a revoked link from a displaced one.
 *
 * <p>A stored type: its name and its components are part of the stored format. The verifier
 * digest is copied on the way in and out; {@link #toString()} never shows it (CWE-522,
 * CWE-532).</p>
 *
 * @param owner          the account, as the user name in the default tenant
 * @param lookupKey      the selector
 * @param verifierDigest SHA-256 of the verifier
 * @param issuedAt       when the link was issued
 * @param expiresAt      first instant at which the link no longer works
 * @param status         the status of the {@code ResetTokenStore} interface
 * @param state          the single-use state; {@link SingleUseState#OPEN} exactly while the
 *                       status is {@link ResetTokenStatus#ISSUED}
 * @param version        the version of the {@code ResetTokenStore} interface, at least 1
 */
record ResetLink(TokenOwner owner, String lookupKey, byte[] verifierDigest, Instant issuedAt,
                 Instant expiresAt, ResetTokenStatus status, SingleUseState state, long version)
    implements SingleUseTokenRecord<ResetLink> {

  /** Validates the components and copies the digest. */
  ResetLink {
    Objects.requireNonNull(owner, "owner");
    Objects.requireNonNull(lookupKey, "lookupKey");
    Objects.requireNonNull(verifierDigest, "verifierDigest");
    verifierDigest = verifierDigest.clone();
    Objects.requireNonNull(issuedAt, "issuedAt");
    Objects.requireNonNull(expiresAt, "expiresAt");
    Objects.requireNonNull(status, "status");
    Objects.requireNonNull(state, "state");
    if ((status == ResetTokenStatus.ISSUED) != (state == SingleUseState.OPEN)) {
      throw new IllegalArgumentException("a link is OPEN exactly while it is ISSUED, was "
          + status + "/" + state);
    }
  }

  /**
   * The stored form of a record handed to the store.
   *
   * @param record the record; non-null
   * @param now    the time that tells an expired link from a displaced one
   * @return the link
   */
  static ResetLink of(ResetTokenRecord record, Instant now) {
    Objects.requireNonNull(record, "record");
    return new ResetLink(TokenOwner.of(record.username()), record.selector(),
        record.digest().copyVerifierDigest(), record.issuedAt(), record.expiresAt(),
        record.status(), stateOf(record.status(), record.expiresAt(), now), record.version());
  }

  /** @return the record of the {@code ResetTokenStore} interface */
  ResetTokenRecord toRecord() {
    return new ResetTokenRecord(new TokenDigestRecord(lookupKey, verifierDigest), owner.key(),
        issuedAt, expiresAt, status, version);
  }

  /**
   * The next status, as {@link ResetTokenRecord#withStatus} counts it: the version increases
   * by one.
   *
   * @param target the new status
   * @param now    the time that tells an expired link from a displaced one
   * @return the copy
   */
  ResetLink withStatus(ResetTokenStatus target, Instant now) {
    return new ResetLink(owner, lookupKey, verifierDigest, issuedAt, expiresAt, target,
        stateOf(target, expiresAt, now), version + 1);
  }

  /**
   * The single-use state of a status. {@link ResetTokenStatus#EXPIRED} is what the
   * {@code ResetTokenStore} interface writes for a displaced link as well as for a lapsed one;
   * the expiry tells them apart.
   */
  private static SingleUseState stateOf(ResetTokenStatus status, Instant expiresAt, Instant now) {
    return switch (status) {
      case ISSUED -> SingleUseState.OPEN;
      case CONSUMED -> SingleUseState.CONSUMED;
      case REVOKED -> SingleUseState.RETIRED;
      case EXPIRED -> now.isBefore(expiresAt) ? SingleUseState.RETIRED : SingleUseState.EXPIRED;
    };
  }

  @Override
  public TokenPurpose purpose() {
    return TokenPurpose.PASSWORD_RESET;
  }

  @Override
  public byte[] verifierDigest() {
    return verifierDigest.clone();
  }

  /**
   * {@inheritDoc}
   *
   * <p>A retired or expired link becomes {@link ResetTokenStatus#EXPIRED}, as the
   * {@code ResetTokenStore} interface marks a displaced link.</p>
   */
  @Override
  public ResetLink withState(SingleUseState state, long version) {
    ResetTokenStatus next = switch (state) {
      case OPEN -> ResetTokenStatus.ISSUED;
      case CONSUMED -> ResetTokenStatus.CONSUMED;
      case RETIRED, EXPIRED -> ResetTokenStatus.EXPIRED;
    };
    return new ResetLink(owner, lookupKey, verifierDigest, issuedAt, expiresAt, next, state,
        version);
  }

  @Override
  public String toString() {
    return "ResetLink[owner=" + owner + ", lookupKey=" + lookupKey
        + ", verifierDigest=<redacted>, issuedAt=" + issuedAt + ", expiresAt=" + expiresAt
        + ", status=" + status + ", state=" + state + ", version=" + version + "]";
  }
}
