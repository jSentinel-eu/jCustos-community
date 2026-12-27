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

  @Override
  public void contributeCredentials(CredentialBootstrap c) {
    c.hashing(BouncyCastleHashingServices.modern());
  }

  @Override
  public void contributeSessions(SessionBootstrap s) {
    Optional<JCustosVersionStore> versionStore =
        JCustosServiceResolver.findJCustosVersionStore();
    Optional<SubjectIdResolver<Object>> resolver =
        JCustosServiceResolver.findSubjectIdResolver();
    versionStore.ifPresent(s::securityVersion);
    resolver.ifPresent(s::subjectIdResolver);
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
