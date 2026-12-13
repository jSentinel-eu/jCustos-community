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
package eu.jsentinel.jcustos.credential.reset;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.token.single.BasicSingleUseToken;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;

import java.lang.reflect.Method;
import java.time.Clock;
import java.util.Objects;

/**
 * Puts a {@link ResetTokenStore} onto the single-use token core (ER07-B).
 *
 * <p>The reset service of the credential store keeps its links through
 * {@link eu.jsentinel.jcustos.credential.token.single.SingleUseTokenService} since 00.86.00. A
 * {@code ResetTokenStore} - the bundled {@link InMemoryResetTokenStore} or one an application
 * implements - is reached through the adapter {@link #asSingleUse(ResetTokenStore, Clock)}:
 * issuing maps onto {@link ResetTokenStore#replaceOpenTokens}, redeeming onto
 * {@link ResetTokenStore#consumeRetiringOpenTokens}. The adapter is exactly as atomic as these
 * two methods of the store; {@link #isAtomic(ResetTokenStore)} tells whether a store relies on
 * one of their non-atomic defaults, and the adapter reports such a store once with the
 * diagnostic {@code credential/legacy-reset-store-not-atomic}.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class ResetTokenStores {

  /** Diagnostic code of a store that keeps a non-atomic default. */
  public static final String NOT_ATOMIC_CODE = "credential/legacy-reset-store-not-atomic";

  private ResetTokenStores() {
  }

  /**
   * The single-use view of {@code store} for the purpose
   * {@link eu.jsentinel.jcustos.credential.token.single.TokenPurpose#PASSWORD_RESET}.
   *
   * <p>The view knows one purpose, the default tenant and one link per issue - what the reset
   * service needs. A link the store marked {@link ResetTokenStatus#EXPIRED} before its expiry
   * was displaced or retired and is reported as
   * {@link eu.jsentinel.jcustos.credential.token.single.SingleUseState#RETIRED};
   * {@link ResetTokenStatus#REVOKED} is reported as retired as well. The legacy interface has
   * no purge, so {@link SingleUseTokenStore#purgeExpired} removes nothing - the bundled store
   * purges by itself when it is full.</p>
   *
   * @param store the store; non-null
   * @param clock the time source that tells a retired link from an expired one; non-null
   * @return the view
   */
  public static SingleUseTokenStore<BasicSingleUseToken> asSingleUse(ResetTokenStore store,
                                                                     Clock clock) {
    return new LegacyResetTokenStoreAdapter(store, clock);
  }

  /**
   * Whether issuing and redeeming over {@code store} are atomic: {@code true} when the store
   * implements both {@link ResetTokenStore#replaceOpenTokens} and
   * {@link ResetTokenStore#consumeRetiringOpenTokens} itself rather than keeping the
   * interface's defaults.
   *
   * @param store the store; non-null
   * @return whether neither step falls back to a default
   */
  public static boolean isAtomic(ResetTokenStore store) {
    Objects.requireNonNull(store, "store");
    return overrides(store, "replaceOpenTokens", ResetTokenRecord.class)
        && overrides(store, "consumeRetiringOpenTokens", String.class);
  }

  private static boolean overrides(Object store, String name, Class<?>... parameters) {
    try {
      Method method = store.getClass().getMethod(name, parameters);
      return !method.isDefault();
    } catch (NoSuchMethodException unexpected) {
      return false;
    }
  }
}
