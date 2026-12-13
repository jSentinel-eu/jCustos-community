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
package eu.jsentinel.jcustos.persistence.testkit;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.credential.token.single.ClaimOutcome;
import eu.jsentinel.jcustos.credential.token.single.SiblingRule;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenRecord;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenCapacityExceeded;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BiFunction;

/**
 * Runs {@link SingleUseTokenStoreContract} against a store that keeps one fixed purpose - the
 * adapters of the old token-store interfaces (ER07-B.2). The contract issues and claims
 * {@link SingleUseTokenStoreContract#PURPOSE}; this wrapper hands those calls to the store under
 * test with its own purpose and maps the records back. Every other purpose passes unchanged, so
 * the store sees {@link SingleUseTokenStoreContract#OTHER_PURPOSE} as a purpose it does not keep.
 *
 * <p>It also records the time of the last call that carried one in {@link #time()}. The adapter
 * of {@code ResetTokenStore} tells a retired link from an expired one by the time of the lookup,
 * so its binding gives the adapter that clock: a lookup then happens at the time the contract
 * last acted at.</p>
 *
 * @param <R> the record type
 */
final class PurposeMappedStore<R extends SingleUseTokenRecord<R>>
    implements SingleUseTokenStore<R> {

  private final SingleUseTokenStore<R> inner;
  private final TokenPurpose innerPurpose;
  private final BiFunction<R, TokenPurpose, R> repurpose;
  private final TimeOfLastCall time;

  /**
   * @param inner        the store under test
   * @param innerPurpose the only purpose the store keeps
   * @param repurpose    copies a record with another purpose
   * @param time         the clock that records the time of the last call
   */
  PurposeMappedStore(SingleUseTokenStore<R> inner, TokenPurpose innerPurpose,
                     BiFunction<R, TokenPurpose, R> repurpose, TimeOfLastCall time) {
    this.inner = Objects.requireNonNull(inner, "inner");
    this.innerPurpose = Objects.requireNonNull(innerPurpose, "innerPurpose");
    this.repurpose = Objects.requireNonNull(repurpose, "repurpose");
    this.time = Objects.requireNonNull(time, "time");
  }

  /** @return the clock that records the time of the last call */
  TimeOfLastCall time() {
    return time;
  }

  @Override
  public Result<Integer, TokenCapacityExceeded> issueReplacingOpen(TokenOwner owner,
                                                                   List<R> fresh, Instant now,
                                                                   SiblingRule siblings) {
    time.observe(now);
    List<R> mapped = fresh == null ? null : fresh.stream().map(this::toInner).toList();
    return inner.issueReplacingOpen(owner, mapped, now, siblings);
  }

  @Override
  public ClaimOutcome<R> claim(TokenPurpose purpose, String lookupKey, Instant now,
                               SiblingRule siblings) {
    time.observe(now);
    ClaimOutcome<R> outcome = inner.claim(toInner(purpose), lookupKey, now, siblings);
    return switch (outcome) {
      case ClaimOutcome.Claimed<R> claimed ->
          new ClaimOutcome.Claimed<>(toContract(claimed.record()), claimed.retiredSiblings());
      case ClaimOutcome.Unknown<R> unknown -> unknown;
      case ClaimOutcome.AlreadyUsed<R> used -> new ClaimOutcome.AlreadyUsed<>(toContract(used.record()));
      case ClaimOutcome.Expired<R> expired -> new ClaimOutcome.Expired<>(toContract(expired.record()));
      case ClaimOutcome.Retired<R> retired -> new ClaimOutcome.Retired<>(toContract(retired.record()));
    };
  }

  @Override
  public Optional<R> find(TokenPurpose purpose, String lookupKey) {
    return inner.find(toInner(purpose), lookupKey).map(this::toContract);
  }

  @Override
  public List<R> openFor(TokenOwner owner, TokenPurpose purpose, Instant now) {
    time.observe(now);
    return inner.openFor(owner, toInner(purpose), now).stream().map(this::toContract).toList();
  }

  @Override
  public int retireOpen(TokenOwner owner, TokenPurpose purpose, Instant now) {
    time.observe(now);
    return inner.retireOpen(owner, toInner(purpose), now);
  }

  @Override
  public int purgeExpired(Instant now) {
    time.observe(now);
    return inner.purgeExpired(now);
  }

  private TokenPurpose toInner(TokenPurpose purpose) {
    return SingleUseTokenStoreContract.PURPOSE.equals(purpose) ? innerPurpose : purpose;
  }

  private R toInner(R record) {
    return record != null && SingleUseTokenStoreContract.PURPOSE.equals(record.purpose())
        ? repurpose.apply(record, innerPurpose) : record;
  }

  private R toContract(R record) {
    return innerPurpose.equals(record.purpose())
        ? repurpose.apply(record, SingleUseTokenStoreContract.PURPOSE) : record;
  }

  /**
   * A clock that stands at the time of the last call that carried one, and at
   * {@link SingleUseTokenStoreContract#T0} before the first.
   */
  static final class TimeOfLastCall extends Clock {

    private final AtomicReference<Instant> last =
        new AtomicReference<>(SingleUseTokenStoreContract.T0);

    void observe(Instant now) {
      if (now != null) {
        last.set(now);
      }
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return last.get();
    }
  }
}
