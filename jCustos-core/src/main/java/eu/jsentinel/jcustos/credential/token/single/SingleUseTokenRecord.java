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

import java.time.Instant;
import java.util.Objects;

/**
 * The stored half of a token that is redeemed at most once (ER07-B): who it belongs to, what it
 * is for, how the store finds it, when it expires and where it stands. Never the secret - the
 * store sees the lookup key and, for selector/verifier tokens, the digest of the verifier.
 *
 * <p>Implementations are immutable value types, typically records, that may carry fields of
 * their purpose on top (the e-mail address of a verification, the reason of an enrolment link).
 * The store changes a record only through {@link #withState(SingleUseState, long)}, which must
 * return a copy that differs in state and version and in nothing else;
 * {@link SingleUseTokenRecords#transition} checks that on every change.</p>
 *
 * <p>The type parameter is the implementing type itself, so that a store of {@code R} hands out
 * {@code R} again after a state change.</p>
 *
 * @param <R> the implementing record type
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public interface SingleUseTokenRecord<R extends SingleUseTokenRecord<R>> {

  /** @return what the token is for */
  TokenPurpose purpose();

  /** @return whom the token belongs to */
  TokenOwner owner();

  /**
   * The key the store finds the record by - the selector of a selector/verifier token or the
   * deterministic hash of an opaque token. Unique within the purpose; never the secret.
   *
   * @return the non-blank lookup key
   */
  String lookupKey();

  /** @return when the token was issued */
  Instant issuedAt();

  /** @return the first instant at which the token no longer works */
  Instant expiresAt();

  /** @return the lifecycle state */
  SingleUseState state();

  /**
   * Version of the record; every state change increases it by one. Persistent stores use it for
   * optimistic checks.
   *
   * @return the version
   */
  long version();

  /**
   * Returns a copy in {@code state} with {@code version}; every other component stays as it is.
   *
   * @param state   the new state; non-null
   * @param version the new version
   * @return the copy
   */
  R withState(SingleUseState state, long version);

  /**
   * The digest of the verifier for formats that keep the secret half apart from the lookup key
   * (selector/verifier); empty for formats whose lookup key is itself the digest of the whole
   * token. Implementations return a copy.
   *
   * @return a copy of the stored digest, or an empty array
   */
  default byte[] verifierDigest() {
    return new byte[0];
  }

  /**
   * Whether the token has expired at {@code now}: an expiry equal to {@code now} counts as
   * expired, like every other token of jCustos.
   *
   * @param now the instant to compare with; non-null
   * @return {@code true} when {@code now} is not before {@link #expiresAt()}
   */
  default boolean isExpiredAt(Instant now) {
    Objects.requireNonNull(now, "now");
    return !now.isBefore(expiresAt());
  }

  /**
   * Whether the token can be redeemed at {@code now}.
   *
   * @param now the instant to compare with; non-null
   * @return {@code true} when the record is {@link SingleUseState#OPEN} and not expired
   */
  default boolean isRedeemableAt(Instant now) {
    return state() == SingleUseState.OPEN && !isExpiredAt(now);
  }
}
