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
package eu.jsentinel.jcustos.bootstrap;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.BootstrapTokenDiscarded;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.time.Clock;
import java.util.Objects;

/**
 * One-shot startup orchestrator. Call this once during server boot.
 * <p>
 * If bootstrap is required and no token is currently stored, generates a
 * fresh token, persists it, and emits the operator-facing setup banner via
 * the configured {@link BootstrapTokenOutput}. If a token already exists
 * (persistent mode after restart), it is reused so the user can resume the
 * setup.
 * <p>
 * A stored token is only reused when the store vouches for it and it is
 * neither expired nor stamped with a creation instant in the future
 * (JS-SEC-130, CWE-345, CWE-613). {@link FileBootstrapTokenStore#load()}
 * reports a file it does not trust as absent — foreign owner, permissions
 * beyond the owner, or a value the generator cannot have produced — and this
 * method then generates a fresh token and replaces the file.
 * <p>
 * Since 00.87.00 the state service is any {@link BootstrapStateTracker}
 * (ER38); passing a {@link BootstrapStateService} compiles as before. A
 * tracker with a durable completion record ({@link StoreBackedBootstrapStateService},
 * or {@link BootstrapStateService} built with a {@link BootstrapStateStore})
 * generates no token once the completion is recorded, also when no
 * administrator is left. When {@link BootstrapStateTracker#hasAdministrator()}
 * reports an administrator, the startup calls
 * {@link BootstrapStateTracker#recordCompletion()}; a failure to write it is
 * logged and does not stop the start.
 * <p>
 * <strong>Upgrading an existing installation.</strong> Only
 * {@link BootstrapStateService} answers {@code hasAdministrator()} from the
 * administrator store, so only an installation started through it gains the
 * record at its first start on 00.87.00 when it was set up before the record
 * existed. {@link StoreBackedBootstrapStateService} answers from the record
 * itself: on such an installation it reports no administrator, the startup
 * writes no record and generates and emits a fresh token at every start
 * (written to the token file in {@link BootstrapMode#PERSISTENT_FILE}). The
 * token cannot create a second administrator, because
 * {@link InitialAdminBootstrapService} also checks the administrator store,
 * but it should not be handed out. Start an existing installation through
 * {@link BootstrapStateService} built with a {@link BootstrapStateStore}, or
 * call {@link StoreBackedBootstrapStateService#markCompleted()} once before
 * switching to the store-backed service.
 * <p>
 * <strong>Stale tokens (SL002, CWE-613, CWE-459, since 00.87.00).</strong>
 * When no set-up is open - an administrator exists, the completion is
 * recorded, or the mode is {@link BootstrapMode#DISABLED} - a token that is
 * still stored is removed through {@link BootstrapTokenStore#invalidate()}. It
 * outlived the set-up (a failed invalidation, a crash between creating the
 * administrator and invalidating the token, an administrator created by
 * another route) and would otherwise become valid again as soon as no
 * administrator is left. The removal is logged at {@code WARN} as
 * {@value #STALE_TOKEN_REMOVED_CODE} and audited as
 * {@link BootstrapTokenDiscarded}; the token value is never logged. If the
 * removal fails in {@link BootstrapMode#PERSISTENT_FILE}, the start aborts
 * with an {@link IllegalStateException} rather than leave a valid token on
 * disk; in the other modes the failure is logged. Until 00.87.00 the start
 * returned before looking at the token store.
 * <p>
 * <strong>Clock (SL005).</strong> The age of a stored token is judged on the
 * clock passed to
 * {@link #initializeIfRequired(BootstrapStateTracker, BootstrapTokenStore,
 * BootstrapTokenGenerator, BootstrapTokenOutput, BootstrapConfiguration, Clock)};
 * pass the clock of the {@link InitialAdminBootstrapService} so that both
 * decide alike. The overload without a clock uses the system clock.
 */
public final class BootstrapStartup {

  /**
   * Key of the WARN line logged when a stale token is removed at start-up.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String STALE_TOKEN_REMOVED_CODE = "bootstrap/stale-token-removed";

  /** SL002 / ER33: a failing audit sink is reported, never thrown. */
  private static final SafeAuditPublisher AUDIT = new SafeAuditPublisher(BootstrapStartup.class);

  private BootstrapStartup() {
  }

  /**
   * Runs the start-up on the system clock; see
   * {@link #initializeIfRequired(BootstrapStateTracker, BootstrapTokenStore,
   * BootstrapTokenGenerator, BootstrapTokenOutput, BootstrapConfiguration, Clock)}.
   *
   * @param stateService  bootstrap state
   * @param tokenStore    token store
   * @param generator     generates a fresh token
   * @param output        emits the set-up banner
   * @param configuration bootstrap configuration
   */
  public static void initializeIfRequired(
      BootstrapStateTracker stateService,
      BootstrapTokenStore tokenStore,
      BootstrapTokenGenerator generator,
      BootstrapTokenOutput output,
      BootstrapConfiguration configuration) {
    initializeIfRequired(stateService, tokenStore, generator, output, configuration,
        Clock.systemUTC());
  }

  /**
   * Generates or reuses the bootstrap token while the set-up is open, and
   * removes a stale token once it is closed (see the class comment).
   *
   * @param stateService  bootstrap state; non-null
   * @param tokenStore    token store; non-null
   * @param generator     generates a fresh token; non-null
   * @param output        emits the set-up banner; non-null
   * @param configuration bootstrap configuration; non-null
   * @param clock         time source for the token age, the same as the one of
   *                      the {@link InitialAdminBootstrapService}; non-null
   * @throws IllegalStateException when the mode is {@link BootstrapMode#DISABLED}
   *                               without an administrator, or a stale token
   *                               cannot be removed in
   *                               {@link BootstrapMode#PERSISTENT_FILE}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static void initializeIfRequired(
      BootstrapStateTracker stateService,
      BootstrapTokenStore tokenStore,
      BootstrapTokenGenerator generator,
      BootstrapTokenOutput output,
      BootstrapConfiguration configuration,
      Clock clock) {
    Objects.requireNonNull(clock, "clock must not be null");
    if (stateService.mode() == BootstrapMode.DISABLED && !stateService.hasAdministrator()) {
      throw new IllegalStateException(
          "Bootstrap is DISABLED but no administrator account exists. "
              + "The application would be unusable in this state. Set "
              + "SECURITY_BOOTSTRAP_MODE=TRANSIENT_CONSOLE or "
              + "SECURITY_BOOTSTRAP_MODE=PERSISTENT_FILE (or the matching "
              + "security.bootstrap.mode system property) to enable initial "
              + "administrator setup, or pre-provision an administrator before "
              + "starting the server.");
    }
    if (stateService.hasAdministrator()) {
      recordExistingCompletion(stateService);
    }
    if (!stateService.bootstrapRequired()) {
      discardStaleToken(stateService.mode(), tokenStore, clock);
      return;
    }
    // JS-SEC-130: load() already dropped a token file it does not trust, and
    // isExpired also rejects a creation instant in the future — both end in a
    // fresh token that overwrites whatever was found.
    BootstrapToken token = tokenStore.load()
        .filter(existing -> !existing.isExpired(clock.instant(), configuration.tokenValidity()))
        .orElseGet(() -> {
          BootstrapToken fresh = generator.generate();
          tokenStore.save(fresh);
          return fresh;
        });
    output.emit(token, configuration);
  }

  /**
   * SL002: no set-up is open, so a stored token is a leftover. A token file the
   * store does not trust counts as well - it is not adopted, but it is not
   * left lying around either.
   */
  private static void discardStaleToken(BootstrapMode mode, BootstrapTokenStore tokenStore,
                                        Clock clock) {
    boolean found;
    try {
      found = tokenStore.load().isPresent();
    } catch (RuntimeException loadFailed) {
      found = true; // cannot tell - try to remove it
    }
    if (!found && tokenStore instanceof FileBootstrapTokenStore file) {
      found = Files.exists(file.path(), LinkOption.NOFOLLOW_LINKS);
    }
    if (!found) {
      return;
    }
    try {
      tokenStore.invalidate();
    } catch (RuntimeException e) {
      if (mode == BootstrapMode.PERSISTENT_FILE) {
        throw new IllegalStateException("A bootstrap token outlived the initial-administrator "
            + "set-up and could not be removed; the start is aborted so that the token cannot "
            + "become valid again. Remove the token file manually. "
            + "(The token value is never logged.)", e);
      }
      HasLogger.staticLogger().warn("{}: a bootstrap token outlived the initial-administrator "
          + "set-up and could not be removed ({}); the token value is never logged",
          STALE_TOKEN_REMOVED_CODE, e.getClass().getName());
      return;
    }
    HasLogger.staticLogger().warn("{}: a bootstrap token outlived the initial-administrator set-up "
        + "and was removed; check how the set-up was completed (the token value is never logged)",
        STALE_TOKEN_REMOVED_CODE);
    AUDIT.publish(null, () -> new BootstrapTokenDiscarded(clock.instant(),
        BootstrapTokenDiscarded.REASON_STALE_AFTER_SETUP));
  }

  /**
   * ER38: an administrator exists, so the set-up is complete; make sure the
   * durable record says so. Idempotent in every shipped implementation.
   */
  private static void recordExistingCompletion(BootstrapStateTracker stateService) {
    try {
      stateService.recordCompletion();
    } catch (RuntimeException e) {
      HasLogger.staticLogger().warn(
          "An administrator exists but recording the bootstrap completion failed; "
              + "check the bootstrap-state store.", e);
    }
  }
}
