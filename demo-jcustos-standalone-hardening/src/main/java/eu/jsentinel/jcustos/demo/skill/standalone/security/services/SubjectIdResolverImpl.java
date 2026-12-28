package eu.jsentinel.jcustos.demo.skill.standalone.security.services;

import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.User;

/**
 * Maps the application's typed {@link User} to the framework's
 * {@link SubjectId} key. Required for Phase-4c drift detection: the
 * {@code LoginView} needs to derive a stable {@code SubjectId} from
 * the just-authenticated subject to capture a
 * {@code JCustosVersion} snapshot, and the
 * {@code VersionBumper} needs the same mapping to increment that
 * key on role changes.
 *
 * <p>SPI-registered via
 * {@code META-INF/services/eu.jsentinel.jcustos.authorization.api.SubjectIdResolver}.
 */
public final class SubjectIdResolverImpl implements SubjectIdResolver<User> {

  @Override
  public SubjectId resolve(User subject) {
    return SubjectId.of(String.valueOf(subject.id()));
  }

  /**
   * Single-tenant answer. A multi-tenant application returns the subject's real tenant here
   * (from the user directory or the session, after checking the membership): since 00.87.00
   * {@code JCustosPolicies.sameTenant(..)} denies a {@code SUBJECT_TENANT_KEY} access attribute
   * that contradicts it (SC062). Never fill that attribute from request data - subdomain,
   * header or path name a claim, which belongs into the {@code ResourceRef} only.
   * Never return {@code null}: since 00.87.00 a login without a tenant is refused and a
   * session without one is treated as stale (SC057).
   */
  @Override
  public TenantId tenantFor(User subject) {
    return TenantId.DEFAULT;
  }
}
