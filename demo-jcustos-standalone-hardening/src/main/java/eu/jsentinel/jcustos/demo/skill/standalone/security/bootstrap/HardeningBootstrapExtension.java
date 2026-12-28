package eu.jsentinel.jcustos.demo.skill.standalone.security.bootstrap;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.bootstrap.PasswordPolicy;
import eu.jsentinel.jcustos.credential.password.bouncycastle.BouncyCastleHashingServices;
import eu.jsentinel.jcustos.demo.skill.standalone.security.services.PasswordPreflight;
import eu.jsentinel.jcustos.dx.bootstrap.CredentialBootstrap;
import eu.jsentinel.jcustos.dx.bootstrap.SessionBootstrap;
import eu.jsentinel.jcustos.session.JCustosVersionStore;

import java.util.Optional;

/**
 * Hardening-layer extension for the standalone CLI. Argon2id +
 * drift detection. Drift detection in single-session CLIs is
 * largely latent, but wiring it through {@code
 * BootstrapBuilder.apply(...)} keeps the surface uniform across all
 * three adapters.
 *
 * <p>The Argon2id pipeline set with {@code .hashing(...)} is the one
 * the user directory and the first-admin bootstrap hash with — they
 * read {@code JCustosServiceResolver.credentialHashingService()}
 * (JS-SEC-134). The first administrator's password passes the
 * {@link PasswordPreflight}.
 */
public final class HardeningBootstrapExtension implements BootstrapExtension {

  /** Message of the refusal when no {@link JCustosVersionStore} is registered (SL087). */
  public static final String MISSING_VERSION_STORE = "hardening layer: no JCustosVersionStore is"
      + " registered - add META-INF/services/eu.jsentinel.jcustos.session.JCustosVersionStore"
      + " (services-JCustosVersionStore.tmpl)";

  /** Message of the refusal when no {@link SubjectIdResolver} is registered (SL087). */
  public static final String MISSING_SUBJECT_ID_RESOLVER = "hardening layer: no SubjectIdResolver"
      + " is registered - add"
      + " META-INF/services/eu.jsentinel.jcustos.authorization.api.SubjectIdResolver"
      + " (services-SubjectIdResolver.tmpl)";

  @Override
  public void contributeCredentials(CredentialBootstrap c) {
    c.hashing(BouncyCastleHashingServices.modern());
  }

  /**
   * Binds the security version and the subject-id resolver (SL087, CWE-636). Both are the
   * reason this layer exists: without them role changes, password changes and deletions end no
   * running session. A missing {@code META-INF/services} registration therefore stops the start
   * with an {@link IllegalStateException} instead of running as if the layer were applied; until
   * 00.86.00 the binding was skipped without a word.
   *
   * @throws IllegalStateException when no {@link JCustosVersionStore} or no
   *         {@link SubjectIdResolver} is registered
   */
  @Override
  public void contributeSessions(SessionBootstrap s) {
    bindSessions(s, JCustosServiceResolver.findJCustosVersionStore(),
        JCustosServiceResolver.findSubjectIdResolver());
  }

  /**
   * The binding behind {@link #contributeSessions(SessionBootstrap)}, with the two registrations
   * handed in, so a test can show the refusal for an absent one (SL087).
   *
   * @throws IllegalStateException when {@code versionStore} or {@code resolver} is empty
   */
  static void bindSessions(SessionBootstrap s, Optional<JCustosVersionStore> versionStore,
                           Optional<SubjectIdResolver<Object>> resolver) {
    JCustosVersionStore store = versionStore
        .orElseThrow(() -> new IllegalStateException(MISSING_VERSION_STORE));
    SubjectIdResolver<Object> subjects = resolver
        .orElseThrow(() -> new IllegalStateException(MISSING_SUBJECT_ID_RESOLVER));
    s.securityVersion(store);
    s.subjectIdResolver(subjects);
  }

  /**
   * The first administrator's password passes {@link PasswordPreflight}
   * too (JS-SEC-134): the most privileged account is not the one exempt
   * from the blocklist and the breach check. Since 00.87.00 (SL095) through
   * {@link PasswordPreflight#firstAdministratorPolicy(PasswordPolicy)}: a
   * password the breach check could not judge is refused with
   * {@link PasswordPreflight#RETRY_LATER_REASON} instead of counting as clean.
   * The hook feeds the account policy (SL061), so every account the user
   * directory creates is held to the same rule (decision SL095-D1). Before
   * 00.84.00 the standalone preflight had no caller at all.
   */
  @Override
  public PasswordPolicy initialAdminPasswordPolicy(PasswordPolicy base) {
    // SL095: BLOCK - refused with "try again later" while the breach check is unavailable
    return PasswordPreflight.firstAdministratorPolicy(base);
  }

  @Override
  public int order() {
    return 20;
  }
}
