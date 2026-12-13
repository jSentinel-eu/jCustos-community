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

/**
 * Lifecycle state of a {@link SingleUseTokenRecord} (ER07-B).
 *
 * <p>A record starts {@link #OPEN} and leaves that state exactly once; the three other states
 * are final. A record that is no longer open stays in the store until
 * {@link SingleUseTokenStore#purgeExpired(java.time.Instant)} removes it after its expiry, so a
 * token presented again is refused with the precise reason rather than as unknown.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public enum SingleUseState {

  /** Issued and not yet redeemed, retired or expired. */
  OPEN,
  /** Redeemed; presenting it again is a replay. */
  CONSUMED,
  /** Displaced by a newer sibling or retired by the application before it was redeemed. */
  RETIRED,
  /** Presented after its expiry, or retired after its expiry. */
  EXPIRED
}
