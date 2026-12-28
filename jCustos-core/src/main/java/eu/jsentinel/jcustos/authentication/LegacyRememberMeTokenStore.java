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
package eu.jsentinel.jcustos.authentication;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * The former {@code default} implementations of the five operations of
 * {@link RememberMeTokenStore} that were added in 00.84.00, for a store that implements only the
 * older operations ({@code findByHash}, {@code save}, {@code deleteByHash},
 * {@code deleteBySubject(tenant, subject)}, {@code purgeExpired}).
 *
 * <p><strong>Not atomic, no trail, no invalidation mark (SC055, CWE-367, CWE-613,
 * CWE-294).</strong> Before 00.87.00 these were the {@code default} methods of
 * {@link RememberMeTokenStore}, so a store written for an earlier release inherited them without
 * noticing:
 * <ul>
 *   <li>{@link #markRotated} claims through {@link #deleteByHash} and {@link #findRotated} always
 *       answers empty - a stolen token that was rotated away and is presented again by its owner
 *       is not recognised, so the thief's successor is neither revoked nor the theft logged or
 *       audited (JS-SEC-128);</li>
 *   <li>{@link #rotate} claims and then stores the successor in two calls, and
 *       {@link #saveUnlessInvalidated} stores unconditionally - a {@code revokeAll} that lands
 *       between them is undone by the successor (JS-SEC-129);</li>
 *   <li>{@link #deleteBySubject(TenantId, SubjectId, Instant)} deletes without leaving the
 *       "invalid before" mark.</li>
 * </ul>
 * The class exists so that such a store keeps working after the operations became abstract - as
 * a visible, deliberate choice: {@link StoreBackedRememberMeService} logs
 * {@value #NOT_ATOMIC_CODE} once per store class, and {@value #NO_TRAIL_CODE} as well while
 * {@link #markRotated} and {@link #findRotated} are the ones of this class, and answers
 * {@code false} from {@link StoreBackedRememberMeService#storeIsAtomic()} and
 * {@link StoreBackedRememberMeService#storeKeepsRotationTrail()}. A subclass may implement some
 * of the operations itself; the two answers then follow what it implements. A store meant for
 * production implements all five, the three rotation and revocation operations each as one
 * atomic step, and runs {@code RememberMeTokenStoreContract} from
 * {@code jCustos-persistence-testkit} without its opt-outs.
 *
 * <p>Experimental API: may change in a later 00.x release.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public abstract class LegacyRememberMeTokenStore implements RememberMeTokenStore {

  /**
   * Diagnostic code of a remember-me store that keeps one of the non-atomic implementations of
   * {@link #rotate}, {@link #saveUnlessInvalidated} or
   * {@link #deleteBySubject(TenantId, SubjectId, Instant)}.
   *
   * @since 00.87.00
   */
  public static final String NOT_ATOMIC_CODE =
      "authentication/legacy-remember-me-store-not-atomic";

  /**
   * Diagnostic code of a remember-me store that keeps the trail-less implementations of
   * {@link #markRotated} or {@link #findRotated}: a replayed token is not recognised.
   *
   * @since 00.87.00
   */
  public static final String NO_TRAIL_CODE = "authentication/legacy-remember-me-store-no-trail";

  /**
   * For subclasses.
   *
   * @since 00.87.00
   */
  protected LegacyRememberMeTokenStore() {
  }

  /**
   * Whether {@code store} implements {@link #rotate}, {@link #saveUnlessInvalidated} and
   * {@link #deleteBySubject(TenantId, SubjectId, Instant)} itself: {@code false} for a store that
   * extends this class and keeps at least one of these implementations. A decorator that
   * implements {@link RememberMeTokenStore} and delegates to such a store answers {@code true};
   * the answer is a diagnosis, not a proof.
   *
   * @param store the store; non-null
   * @return {@code false} when a non-atomic implementation of this class is in use
   * @since 00.87.00
   */
  public static boolean isAtomic(RememberMeTokenStore store) {
    Objects.requireNonNull(store, "store");
    if (!(store instanceof LegacyRememberMeTokenStore)) {
      return true;
    }
    return DefaultMethodProbe.overridesBelow(store, LegacyRememberMeTokenStore.class, "rotate",
        String.class, RememberMeTokenRecord.class, Instant.class)
        && DefaultMethodProbe.overridesBelow(store, LegacyRememberMeTokenStore.class,
        "saveUnlessInvalidated", RememberMeTokenRecord.class)
        && DefaultMethodProbe.overridesBelow(store, LegacyRememberMeTokenStore.class,
        "deleteBySubject", TenantId.class, SubjectId.class, Instant.class);
  }

  /**
   * Whether {@code store} keeps a rotation trail: {@code false} for a store that extends this
   * class and keeps its {@link #markRotated} or {@link #findRotated}.
   *
   * @param store the store; non-null
   * @return {@code false} when a replayed token cannot be recognised
   * @since 00.87.00
   */
  public static boolean keepsRotationTrail(RememberMeTokenStore store) {
    Objects.requireNonNull(store, "store");
    if (!(store instanceof LegacyRememberMeTokenStore)) {
      return true;
    }
    return DefaultMethodProbe.overridesBelow(store, LegacyRememberMeTokenStore.class,
        "markRotated", String.class, Instant.class)
        && DefaultMethodProbe.overridesBelow(store, LegacyRememberMeTokenStore.class,
        "findRotated", String.class);
  }

  /**
   * Claims through {@link #deleteByHash}; leaves no trail.
   *
   * @param tokenHash hash of the presented token; non-blank
   * @param at        rotation instant; non-null, otherwise unused
   * @return {@code true} when a record was removed
   * @since 00.87.00
   */
  @Override
  public boolean markRotated(String tokenHash, Instant at) {
    Objects.requireNonNull(at, "at must not be null");
    return deleteByHash(tokenHash);
  }

  /**
   * Always empty: this implementation keeps no trail, and a token that was rotated away is
   * indistinguishable from one that never existed.
   *
   * @param tokenHash token hash; non-blank
   * @return empty
   * @since 00.87.00
   */
  @Override
  public Optional<RotatedToken> findRotated(String tokenHash) {
    return Optional.empty();
  }

  /**
   * Calls {@link #markRotated} and then {@link #saveUnlessInvalidated} - two steps, not one; a
   * {@link #deleteBySubject} that lands between the two is undone by the successor unless
   * {@code saveUnlessInvalidated} refuses it.
   *
   * @param oldHash   hash of the presented token; non-blank
   * @param successor the record that replaces it; non-null
   * @param now       rotation instant; non-null
   * @return {@code true} when the claim succeeded and the successor was stored
   * @since 00.87.00
   */
  @Override
  public boolean rotate(String oldHash, RememberMeTokenRecord successor, Instant now) {
    Objects.requireNonNull(successor, "successor must not be null");
    Objects.requireNonNull(now, "now must not be null");
    if (!markRotated(oldHash, now)) {
      return false;
    }
    return saveUnlessInvalidated(successor);
  }

  /**
   * Stores {@code record} unconditionally - there is no mark to check.
   *
   * @param record record to persist; non-null
   * @return always {@code true}
   * @since 00.87.00
   */
  @Override
  public boolean saveUnlessInvalidated(RememberMeTokenRecord record) {
    save(record);
    return true;
  }

  /**
   * Deletes through {@link #deleteBySubject(TenantId, SubjectId)} and leaves no mark.
   *
   * @param tenant        tenant scope; non-null
   * @param subjectId     subject; non-null
   * @param invalidBefore the revocation instant; non-null, otherwise unused
   * @return number of live records removed
   * @since 00.87.00
   */
  @Override
  public int deleteBySubject(TenantId tenant, SubjectId subjectId, Instant invalidBefore) {
    Objects.requireNonNull(invalidBefore, "invalidBefore must not be null");
    return deleteBySubject(tenant, subjectId);
  }
}
