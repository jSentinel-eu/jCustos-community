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

/**
 * What {@link SingleUseTokenStore#claim} did (ER07-B). Exactly one of any number of concurrent
 * claims of one record is {@link Claimed}; every other one sees the record's final state. A
 * claim never consumes a record other than the one it names ({@link Stale}).
 *
 * <p>All variants except {@link Claimed} must reach the client as one and the same generic
 * failure (CWE-203); the distinction is for the audit trail.</p>
 *
 * @param <R> the record type
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public sealed interface ClaimOutcome<R extends SingleUseTokenRecord<R>>
    permits ClaimOutcome.Claimed, ClaimOutcome.Unknown, ClaimOutcome.AlreadyUsed,
            ClaimOutcome.Expired, ClaimOutcome.Retired, ClaimOutcome.Stale {

  /**
   * The record was open and unexpired and is now {@link SingleUseState#CONSUMED}.
   *
   * @param record          the consumed record
   * @param retiredSiblings how many open siblings the claim retired under its {@link SiblingRule}
   * @param <R>             the record type
   */
  record Claimed<R extends SingleUseTokenRecord<R>>(R record, int retiredSiblings)
      implements ClaimOutcome<R> {
    /** Validates the components. */
    public Claimed {
      Objects.requireNonNull(record, "record");
      if (retiredSiblings < 0) {
        throw new IllegalArgumentException("retiredSiblings must be >= 0");
      }
    }
  }

  /**
   * No record of the purpose has the lookup key - never issued, or purged after its expiry or
   * after it was closed.
   *
   * @param <R> the record type
   */
  record Unknown<R extends SingleUseTokenRecord<R>>() implements ClaimOutcome<R> {
  }

  /**
   * The record was already consumed: the token is presented a second time (replay signal).
   *
   * @param record the stored record, unchanged
   * @param <R>    the record type
   */
  record AlreadyUsed<R extends SingleUseTokenRecord<R>>(R record) implements ClaimOutcome<R> {
    /** Validates the component. */
    public AlreadyUsed {
      Objects.requireNonNull(record, "record");
    }
  }

  /**
   * The record has expired. A record that was still open is now {@link SingleUseState#EXPIRED}.
   *
   * @param record the stored record after the claim
   * @param <R>    the record type
   */
  record Expired<R extends SingleUseTokenRecord<R>>(R record) implements ClaimOutcome<R> {
    /** Validates the component. */
    public Expired {
      Objects.requireNonNull(record, "record");
    }
  }

  /**
   * The record was retired - displaced by a newer sibling, retired by the redemption of a
   * sibling, or retired by the application.
   *
   * @param record the stored record, unchanged
   * @param <R>    the record type
   */
  record Retired<R extends SingleUseTokenRecord<R>>(R record) implements ClaimOutcome<R> {
    /** Validates the component. */
    public Retired {
      Objects.requireNonNull(record, "record");
    }
  }

  /**
   * The lookup key now names another record than the one the caller verified (RF08): the
   * verified record was purged after it was closed or had expired, and the key was issued again
   * before the claim. The stored record is left unchanged - it was never presented - and is not
   * handed out. To the holder of the token this is the same as {@link Unknown}: the record the
   * token belonged to no longer exists.
   *
   * @param <R> the record type
   * @since 00.86.00
   */
  record Stale<R extends SingleUseTokenRecord<R>>() implements ClaimOutcome<R> {
  }
}
