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
package eu.jsentinel.jcustos.dx.internal;

import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.api.permissions.RolePermissionMapping;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnConfigurationKeys;
import eu.jsentinel.jcustos.dx.bootstrap.SecurityKeyBootstrap;

import java.time.Clock;
import java.util.Collection;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * Records {@link SecurityKeyBootstrap} calls into a {@link SecurityKeyState} (00.86.00, S9).
 *
 * @since 00.86.00
 */
final class SecurityKeyBootstrapImpl implements SecurityKeyBootstrap {

  private final SecurityKeyState state;

  SecurityKeyBootstrapImpl(SecurityKeyState state) {
    this.state = Objects.requireNonNull(state, "state");
  }

  @Override
  public SecurityKeyBootstrap currentAssurance(Supplier<Optional<AuthenticationAssurance>> source) {
    state.currentAssurance(Objects.requireNonNull(source, "source"));
    return this;
  }

  @Override
  public SecurityKeyBootstrap permissionMapping(RolePermissionMapping mapping) {
    state.permissionMapping(Objects.requireNonNull(mapping, "mapping"));
    return this;
  }

  @Override
  public SecurityKeyBootstrap knownRoles(Collection<RoleName> roles) {
    Objects.requireNonNull(roles, "roles");
    roles.forEach(role -> Objects.requireNonNull(role, "roles must not contain null"));
    state.addKnownRoles(roles);
    return this;
  }

  @Override
  public SecurityKeyBootstrap configurationKeys(WebAuthnConfigurationKeys keys) {
    state.configurationKeys(Objects.requireNonNull(keys, "keys"));
    return this;
  }

  @Override
  public SecurityKeyBootstrap clock(Clock clock) {
    state.clock(Objects.requireNonNull(clock, "clock"));
    return this;
  }
}
