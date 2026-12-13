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
package eu.jsentinel.jcustos.webauthn;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyId;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;

/**
 * In-memory table of pending ceremonies (Architecture 3.5, 6.5): single use through an atomic
 * remove, expired entries dropped on every admission and every consumption, capacity bounded
 * per binding and in total, overflow refused rather than evicting a pending ceremony.
 *
 * <p>All operations hold the monitor of this object; the per-binding count walks the table,
 * which is bounded by {@link WebAuthnConfiguration#maxPendingCeremonies()}. The table is
 * volatile and local to one node (open point 14); the store SPI of jCustos-core
 * ({@code WebAuthnCeremonyStore} on {@code SingleUseTokenStore}) replaces it in a later work
 * package.</p>
 */
final class PendingCeremonies {

  private final Map<CeremonyId, PendingCeremony> pending = new HashMap<>();
  private final int maxTotal;
  private final int maxPerBinding;

  PendingCeremonies(int maxTotal, int maxPerBinding) {
    this.maxTotal = maxTotal;
    this.maxPerBinding = maxPerBinding;
  }

  /**
   * Admits a new ceremony unless a limit is reached.
   *
   * @return the id on success, {@link CeremonyError.Throttled} when full
   */
  synchronized Result<CeremonyId, CeremonyError> admit(CeremonyId id, PendingCeremony ceremony, Instant now) {
    Instant earliestOfBinding = null;
    Instant earliestOverall = null;
    int ofBinding = 0;
    Iterator<PendingCeremony> it = pending.values().iterator();
    while (it.hasNext()) {
      PendingCeremony existing = it.next();
      if (!existing.expiresAt().isAfter(now)) {
        it.remove();
        continue;
      }
      if (earliestOverall == null || existing.expiresAt().isBefore(earliestOverall)) {
        earliestOverall = existing.expiresAt();
      }
      if (existing.boundTo(ceremony.bindingDigest())) {
        ofBinding++;
        if (earliestOfBinding == null || existing.expiresAt().isBefore(earliestOfBinding)) {
          earliestOfBinding = existing.expiresAt();
        }
      }
    }
    if (ofBinding >= maxPerBinding) {
      return Result.failure(new CeremonyError.Throttled(Duration.between(now, earliestOfBinding)));
    }
    if (pending.size() >= maxTotal) {
      return Result.failure(new CeremonyError.Throttled(Duration.between(now, earliestOverall)));
    }
    if (pending.putIfAbsent(id, ceremony) != null) {
      throw new IllegalStateException("ceremony id collision");
    }
    return Result.success(id);
  }

  /**
   * Takes a ceremony out of the table; it can never be used again, whatever the outcome.
   *
   * @return the ceremony, or why there is none to use
   */
  synchronized Result<PendingCeremony, CeremonyError> consume(CeremonyId id, Instant now) {
    PendingCeremony ceremony = pending.remove(id);
    pending.values().removeIf(other -> !other.expiresAt().isAfter(now));
    if (ceremony == null) {
      return Result.failure(new CeremonyError.ChallengeUnknownOrUsed());
    }
    if (!ceremony.expiresAt().isAfter(now)) {
      return Result.failure(new CeremonyError.ChallengeExpired());
    }
    return Result.success(ceremony);
  }

  synchronized int size() {
    return pending.size();
  }
}
