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
 * The non-atomic implementation of the three operations of {@link RefreshTokenStore} that were
 * added in 00.84.00, for a store that implements only the older single-record operations
 * ({@code findByHash}, {@code save}, {@code markReplaced}, {@code markRevoked},
 * {@code deleteBySubject(tenant, subject)}, {@code purgeExpired}).
 *
 * <p><strong>Not atomic, no invalidation mark (SC055, CWE-367, CWE-613).</strong> Before
 * 00.87.00 these were the {@code default} methods of {@link RefreshTokenStore}, so a store
 * written for an earlier release inherited them without noticing:
 * <ul>
 *   <li>{@link #rotate} claims with {@link #markReplaced}, reads the record again and stores the
 *       successor with {@link #save} - a {@code revokeAll} or a revocation of the family that
 *       lands between the read and the save is lost, and the successor stays valid;</li>
 *   <li>{@link #saveUnlessInvalidated} stores unconditionally - a token issued by an operation
 *       that started before a {@code revokeAll} survives it;</li>
 *   <li>{@link #deleteBySubject(TenantId, SubjectId, Instant)} deletes without leaving the
 *       "invalid before" mark that the two other operations would check.</li>
 * </ul>
 * The class exists so that such a store keeps working after the operations became abstract - as
 * a visible, deliberate choice: {@link TokenService} logs {@value #NOT_ATOMIC_CODE} once per store
 * class and answers {@code false} from {@link TokenService#storeIsAtomic()}, and the bootstrap
 * reports {@code dx/refresh-tokens-store-not-atomic} for a service registered with
 * {@code .refreshTokens(...)}. A store meant for production implements the three operations
 * itself, each as one atomic step, and runs {@code RefreshTokenStoreContract} from
 * {@code jCustos-persistence-testkit} without its opt-out.
 *
 * <p>Experimental API: may change in a later 00.x release.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public abstract class LegacyRefreshTokenStore implements RefreshTokenStore {

  /**
   * Diagnostic code of a refresh-token store that extends this class, logged once per store
   * class by {@link TokenService}.
   *
   * @since 00.87.00
   */
  public static final String NOT_ATOMIC_CODE = "authentication/legacy-refresh-store-not-atomic";

  /**
   * For subclasses.
   *
   * @since 00.87.00
   */
  protected LegacyRefreshTokenStore() {
  }

  /**
   * Whether {@code store} implements the three atomic operations itself: {@code false} for a
   * store that extends this class and keeps at least one of its implementations. A decorator that
   * implements {@link RefreshTokenStore} and delegates to such a store answers {@code true}; the
   * answer is a diagnosis, not a proof - only {@code RefreshTokenStoreContract} shows whether a
   * store is atomic under contention.
   *
   * @param store the store; non-null
   * @return {@code false} when a non-atomic implementation of this class is in use
   * @since 00.87.00
   */
  public static boolean isAtomic(RefreshTokenStore store) {
    Objects.requireNonNull(store, "store");
    if (!(store instanceof LegacyRefreshTokenStore)) {
      return true;
    }
    return DefaultMethodProbe.overridesBelow(store, LegacyRefreshTokenStore.class, "rotate",
        String.class, RefreshTokenRecord.class, Instant.class)
        && DefaultMethodProbe.overridesBelow(store, LegacyRefreshTokenStore.class,
        "saveUnlessInvalidated", RefreshTokenRecord.class)
        && DefaultMethodProbe.overridesBelow(store, LegacyRefreshTokenStore.class,
        "deleteBySubject", TenantId.class, SubjectId.class, Instant.class);
  }

  /**
   * Claims with {@link #markReplaced}, reads the old record again and stores the successor with
   * {@link #save} - three steps, not one. It refuses a record that was revoked, deleted or had
   * expired before the claim, but a {@link #markRevoked} or {@link #deleteBySubject} that lands
   * between the read and the save is lost.
   *
   * @param oldHash   hash of the presented token; non-blank
   * @param successor the record that replaces it; non-null
   * @param now       reference instant for the expiry check; non-null
   * @return {@code true} when the claim succeeded and the successor was stored
   * @since 00.87.00
   */
  @Override
  public boolean rotate(String oldHash, RefreshTokenRecord successor, Instant now) {
    Objects.requireNonNull(successor, "successor must not be null");
    Objects.requireNonNull(now, "now must not be null");
    if (!markReplaced(oldHash, successor.tokenHash(), now)) {
      return false;
    }
    Optional<RefreshTokenRecord> claimed = findByHash(oldHash);
    if (claimed.isEmpty() || claimed.get().isRevoked() || claimed.get().isExpired(now)) {
      // Revoked, expired or deleted before the claim: the claim spent a dead
      // token; do not give it a successor.
      return false;
    }
    save(successor);
    return true;
  }

  /**
   * Stores {@code record} unconditionally - there is no mark to check.
   *
   * @param record record to persist; non-null
   * @return always {@code true}
   * @since 00.87.00
   */
  @Override
  public boolean saveUnlessInvalidated(RefreshTokenRecord record) {
    save(record);
    return true;
  }

  /**
   * Deletes through {@link #deleteBySubject(TenantId, SubjectId)} and leaves no mark.
   *
   * @param tenant        tenant scope; non-null
   * @param subjectId     subject; non-null
   * @param invalidBefore the revocation instant; non-null, otherwise unused
   * @return number of records removed
   * @since 00.87.00
   */
  @Override
  public int deleteBySubject(TenantId tenant, SubjectId subjectId, Instant invalidBefore) {
    Objects.requireNonNull(invalidBefore, "invalidBefore must not be null");
    return deleteBySubject(tenant, subjectId);
  }
}
