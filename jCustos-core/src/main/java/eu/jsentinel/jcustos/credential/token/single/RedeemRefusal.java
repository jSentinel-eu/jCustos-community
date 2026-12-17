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
package eu.jsentinel.jcustos.credential.token.single;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Objects;
import java.util.Optional;

/**
 * Why {@link SingleUseTokenService#redeem} refused a presented token (ER07-B).
 *
 * <p>Every variant must reach the client as one and the same generic failure (CWE-203,
 * CWE-208); the distinction is for the audit trail. Only the variants after the secret was
 * verified - {@link CheckFailed}, {@link AlreadyUsed}, {@link Expired} and {@link Retired} -
 * carry the record.</p>
 *
 * @param <R> the record type
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public sealed interface RedeemRefusal<R extends SingleUseTokenRecord<R>>
    permits RedeemRefusal.Malformed, RedeemRefusal.Unknown, RedeemRefusal.Mismatch,
            RedeemRefusal.CheckFailed, RedeemRefusal.AlreadyUsed, RedeemRefusal.Expired,
            RedeemRefusal.Retired {

  /** Common prefix of the codes. */
  String CODE_PREFIX = "credential/single-use-token-";

  /** @return stable diagnostic code */
  String code();

  /** @return the record when the secret was verified, otherwise empty */
  default Optional<R> record() {
    return Optional.empty();
  }

  /**
   * The presented value cannot be read by the purpose's format.
   *
   * @param <R> the record type
   */
  record Malformed<R extends SingleUseTokenRecord<R>>() implements RedeemRefusal<R> {
    @Override
    public String code() {
      return CODE_PREFIX + "malformed";
    }
  }

  /**
   * No record of the purpose in the caller's tenant has the presented lookup key - or the
   * record the secret was verified against was purged before the claim and its key issued
   * again for another record, which the claim leaves alone ({@link ClaimOutcome.Stale}, RF08).
   *
   * @param <R> the record type
   */
  record Unknown<R extends SingleUseTokenRecord<R>>() implements RedeemRefusal<R> {
    @Override
    public String code() {
      return CODE_PREFIX + "unknown";
    }
  }

  /**
   * A record has the lookup key, but the secret does not match it - a guessed or tampered
   * token. Carries no record, so nothing about the record reaches the caller.
   *
   * @param <R> the record type
   */
  record Mismatch<R extends SingleUseTokenRecord<R>>() implements RedeemRefusal<R> {
    @Override
    public String code() {
      return CODE_PREFIX + "mismatch";
    }
  }

  /**
   * The token is valid, but the caller's check of the record failed; the record stays open.
   *
   * @param stored the record
   * @param <R>    the record type
   */
  record CheckFailed<R extends SingleUseTokenRecord<R>>(R stored) implements RedeemRefusal<R> {
    /** Validates the component. */
    public CheckFailed {
      Objects.requireNonNull(stored, "stored");
    }

    @Override
    public String code() {
      return CODE_PREFIX + "check-failed";
    }

    @Override
    public Optional<R> record() {
      return Optional.of(stored);
    }
  }

  /**
   * The token was redeemed before (replay signal).
   *
   * @param stored the consumed record
   * @param <R>    the record type
   */
  record AlreadyUsed<R extends SingleUseTokenRecord<R>>(R stored) implements RedeemRefusal<R> {
    /** Validates the component. */
    public AlreadyUsed {
      Objects.requireNonNull(stored, "stored");
    }

    @Override
    public String code() {
      return CODE_PREFIX + "already-used";
    }

    @Override
    public Optional<R> record() {
      return Optional.of(stored);
    }
  }

  /**
   * The token has expired.
   *
   * @param stored the expired record
   * @param <R>    the record type
   */
  record Expired<R extends SingleUseTokenRecord<R>>(R stored) implements RedeemRefusal<R> {
    /** Validates the component. */
    public Expired {
      Objects.requireNonNull(stored, "stored");
    }

    @Override
    public String code() {
      return CODE_PREFIX + "expired";
    }

    @Override
    public Optional<R> record() {
      return Optional.of(stored);
    }
  }

  /**
   * The token was displaced by a newer one or retired.
   *
   * @param stored the retired record
   * @param <R>    the record type
   */
  record Retired<R extends SingleUseTokenRecord<R>>(R stored) implements RedeemRefusal<R> {
    /** Validates the component. */
    public Retired {
      Objects.requireNonNull(stored, "stored");
    }

    @Override
    public String code() {
      return CODE_PREFIX + "retired";
    }

    @Override
    public Optional<R> record() {
      return Optional.of(stored);
    }
  }
}
