/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.dx.bootstrap;

import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.permissions.RolePermissionMapping;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnConfigurationKeys;

import java.time.Clock;
import java.util.Collection;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * Sub-builder of {@code .securityKeys(services, config)} (Architecture-WebAuthn 2.4 of 00.86.00,
 * work package S9). The bundle ({@code WebAuthnServices}) carries the ceremony service, the
 * stores and the policy; this sub-builder takes what only the wiring needs.
 *
 * <p>Working name adapted: the architecture's sketch recorded the role rules, the step-up age,
 * the enrolment period and the recovery-code count here. They are part of the
 * {@code SecurityKeyPolicy} of the bundle instead, because the ceremony service is built before
 * the bootstrap and decides with that policy; recording them a second time would allow two
 * different policies. The configuration keys of {@link WebAuthnConfigurationKeys} set them.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public interface SecurityKeyBootstrap {

  /**
   * The assurance of the current session or request, for the role withholding. The Vaadin
   * bootstrap uses {@code VaadinAuthenticationAssurance::current} unless this is set. Without a
   * source (REST, standalone) a role with a requirement is withheld from every request and
   * {@code webauthn/withholding-without-assurance} is reported.
   *
   * @param source the source; non-null
   * @return this sub-builder
   */
  SecurityKeyBootstrap currentAssurance(Supplier<Optional<AuthenticationAssurance>> source);

  /**
   * The permissions of each role, so that the withholding takes away exactly the permissions of
   * a withheld role. Without a mapping a subject keeps no permission at all while a role is
   * withheld.
   *
   * @param mapping the mapping; non-null
   * @return this sub-builder
   */
  SecurityKeyBootstrap permissionMapping(RolePermissionMapping mapping);

  /**
   * Roles that {@code webauthn/requiring-role-implied} checks against the role hierarchy in
   * addition to the roles of the policy and the roles the hierarchy declares
   * ({@code RoleHierarchy.declaredRoles()}, answered by {@code StaticRoleHierarchy}). Needed only
   * for a hierarchy of the application that cannot enumerate its roles - for example
   * {@code superuser} when it has no rule of its own but inherits a role that has one.
   *
   * @param roles the roles; non-null
   * @return this sub-builder
   */
  SecurityKeyBootstrap knownRoles(Collection<RoleName> roles);

  /**
   * The source of the configuration keys the bundle is compared with; default
   * {@code new WebAuthnConfigurationKeys()} (system properties, then environment variables).
   *
   * @param keys the keys; non-null
   * @return this sub-builder
   */
  SecurityKeyBootstrap configurationKeys(WebAuthnConfigurationKeys keys);

  /**
   * The clock of the requirement tracker, the withholding and the age check of the metadata BLOB;
   * default the UTC system clock.
   *
   * @param clock the clock; non-null
   * @return this sub-builder
   */
  SecurityKeyBootstrap clock(Clock clock);
}
