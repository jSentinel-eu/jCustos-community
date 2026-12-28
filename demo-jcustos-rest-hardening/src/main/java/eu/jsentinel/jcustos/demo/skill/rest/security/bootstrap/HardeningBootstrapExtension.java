package eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.bootstrap.PasswordPolicy;
import eu.jsentinel.jcustos.credential.password.bouncycastle.BouncyCastleHashingServices;
import eu.jsentinel.jcustos.demo.skill.rest.security.services.PasswordPreflight;
import eu.jsentinel.jcustos.dx.bootstrap.CredentialBootstrap;
import eu.jsentinel.jcustos.dx.bootstrap.SessionBootstrap;
import eu.jsentinel.jcustos.session.JCustosVersionStore;

import java.util.Optional;

/**
 * Hardening-layer extension. Contributes Argon2id hashing,
 * Phase-4c drift-detection wiring and the password preflight for the
 * first administrator and every account of the user API to the layer-1
 * bootstrap chain.
 *
 * <p>The Argon2id pipeline set with {@code .hashing(...)} is the one
 * the user directory and the first-admin bootstrap hash with — they
 * read {@code JCustosServiceResolver.credentialHashingService()}
 * (JS-SEC-134). Hashes written before the switch verify and are
 * replaced on the next successful login.
 *
 * <p>{@link #order()} returns 20 so this runs after persistence's
 * {@code storeBacked(...)} session-store wire stays in effect while
 * hardening adds the version-store binding on top.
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
   */
  @Override
  public PasswordPolicy initialAdminPasswordPolicy(PasswordPolicy base) {
    // SL095: BLOCK - refused with "try again later" while the breach check is unavailable
    return PasswordPreflight.firstAdministratorPolicy(base);
  }

  /**
   * Every account the user API creates or changes passes
   * {@link PasswordPreflight#policy(PasswordPolicy)} on top of the length rule
   * (SL091): the block list and the breach check with
   * {@link eu.jsentinel.jcustos.credential.compromised.CheckFailurePolicy#WARN}
   * (decision SL095-D1, option a). Until 00.87.00 {@code UsersHandler} ran
   * only the preflight and no length rule at all.
   */
  @Override
  public PasswordPolicy accountPasswordPolicy(PasswordPolicy base) {
    return PasswordPreflight.policy(base);
  }

  @Override
  public int order() {
    return 20;
  }
}
