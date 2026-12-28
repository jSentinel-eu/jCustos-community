package eu.jsentinel.jcustos.demo.skill.vaadin.security.bootstrap;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.bootstrap.PasswordPolicy;
import eu.jsentinel.jcustos.credential.password.bouncycastle.BouncyCastleHashingServices;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.services.PreflightPasswordPolicy;
import eu.jsentinel.jcustos.dx.bootstrap.CredentialBootstrap;
import eu.jsentinel.jcustos.dx.bootstrap.SessionBootstrap;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import eu.jsentinel.jcustos.session.ObservableJCustosVersionStore;

import java.util.Optional;

/**
 * Hardening-layer extension. Contributes:
 *
 * <ul>
 *   <li>Argon2id hashing via {@link BouncyCastleHashingServices#modern()}
 *       — replaces the layer-1 PBKDF2 default. Legacy PBKDF2 /
 *       bcrypt / scrypt envelopes still verify and auto-rehash on
 *       next successful login.</li>
 *   <li>Phase-4c drift detection via {@code SessionBootstrap.securityVersion}
 *       + {@code subjectIdResolver} — when both SPIs are SPI-registered
 *       (the hardening skill ships META-INF/services entries for the
 *       in-memory variants), revoking a role mid-session forces the
 *       affected user back to login on the next request.</li>
 *   <li>Since 00.84.00 the version store is registered wrapped in an
 *       {@link ObservableJCustosVersionStore} (R8, JS-SEC-167): the starter's
 *       {@code serviceInit(...)} then installs the bridge that ends the open
 *       session of a user at once when {@code VersionBumper} bumps the version -
 *       over {@code @Push}, without waiting for the user's next click.</li>
 *   <li>Since 00.87.00 the {@code PasswordPreflight} for every account the user
 *       directory creates ({@link #accountPasswordPolicy(PasswordPolicy)}, SL066), on top of
 *       the minimum length; the first administrator is screened through
 *       {@link PreflightPasswordPolicy} as before.</li>
 * </ul>
 *
 * <p>Registered via
 * {@code META-INF/services/eu.jsentinel.jcustos.demo.skill.vaadin.security.bootstrap.BootstrapExtension}.
 * {@link #order()} returns 20 so this runs after any persistence
 * extension — that way persistence's {@code storeBacked(...)}
 * session-store wire stays in effect while hardening adds the
 * version-store binding on top.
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
    // R8 (JS-SEC-167): every bump goes through the registered store, so wrapping it here
    // makes VersionBumper's increments observable; a store that is observable already is kept
    s.securityVersion(observable(store));
    s.subjectIdResolver(subjects);
  }

  /**
   * Every account the user directory creates passes
   * {@link PreflightPasswordPolicy#forAccounts(PasswordPolicy)} on top of {@code base}: the
   * block list and the breach check with {@code CheckFailurePolicy.WARN}, as the REST layer's
   * accounts (decision SL095-D1, option a). Until 00.87.00 only the "New user" dialog ran the
   * preflight, and without a minimum length (SL066).
   */
  @Override
  public PasswordPolicy accountPasswordPolicy(PasswordPolicy base) {
    return PreflightPasswordPolicy.forAccounts(base);
  }

  @Override
  public int order() {
    return 20;
  }

  private static ObservableJCustosVersionStore observable(JCustosVersionStore store) {
    return store instanceof ObservableJCustosVersionStore observable
        ? observable
        : new ObservableJCustosVersionStore(store);
  }
}
