package eu.jsentinel.jcustos.demo.skill.rest.security.services;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.User;

import java.util.Optional;

/**
 * Increments the per-subject {@code JCustosVersion} so any session
 * captured before the bump drifts: the {@code Router}'s
 * {@code RestJCustosVersionFilter} refuses the affected user's open
 * Bearer token on its next request with
 * {@code 401 + WWW-Authenticate: SessionStale}.
 *
 * <p>Call sites: every operation in {@code UsersHandler} that changes
 * an existing account — {@code assignRole}, {@code revokeRole},
 * {@code delete}, {@code changePassword}. When the SPI is absent the
 * bumper changes nothing but logs an ERROR with {@link #MISSING_STORE_CODE}
 * (SL087), so the call sites can stay unconditional without hiding the gap.
 */
public final class VersionBumper implements HasLogger {

  /**
   * Code of the ERROR line written when a bump finds no version store (SL087): the change is
   * stored, but the account's running sessions do not end.
   */
  public static final String MISSING_STORE_CODE = "security/version-store-missing";

  private VersionBumper() {
  }

  /**
   * Increments the per-subject version for {@code user}. Returns the
   * post-increment value, or empty when the
   * {@link JCustosVersionStore} SPI is not registered (e.g. the
   * hardening skill was reverted); the absence is logged on ERROR
   * (SL087).
   */
  public static Optional<Long> bump(User user) {
    if (user == null) {
      return Optional.empty();
    }
    Optional<JCustosVersionStore> storeOpt =
        JCustosServiceResolver.findJCustosVersionStore();
    if (storeOpt.isEmpty()) {
      // SL087 (CWE-636): the change stands, but no session of the account ends - say so
      HasLogger.staticLogger().error("{}: no JCustosVersionStore is registered; the running"
          + " sessions of account {} stay valid after this change", MISSING_STORE_CODE,
          user.id());
      return Optional.empty();
    }
    JCustosVersionKey key = new JCustosVersionKey(
        TenantId.DEFAULT, SubjectId.of(user.id().toString()));
    return Optional.of(storeOpt.get().increment(key).value());
  }
}
