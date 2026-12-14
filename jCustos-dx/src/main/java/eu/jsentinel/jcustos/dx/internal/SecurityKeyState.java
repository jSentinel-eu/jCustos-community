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
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnServices;

import java.time.Clock;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;

/**
 * State recorded by {@code .securityKeys(...)} (00.86.00, S9).
 *
 * <p><strong>Internal API.</strong></p>
 *
 * @since 00.86.00
 */
public final class SecurityKeyState {

  private WebAuthnServices services;
  private Supplier<Optional<AuthenticationAssurance>> currentAssurance;
  private RolePermissionMapping permissionMapping;
  private final Set<RoleName> knownRoles = new LinkedHashSet<>();
  private WebAuthnConfigurationKeys configurationKeys;
  private Clock clock = Clock.systemUTC();

  public WebAuthnServices services() {
    return services;
  }

  public void services(WebAuthnServices services) {
    this.services = services;
  }

  public Supplier<Optional<AuthenticationAssurance>> currentAssurance() {
    return currentAssurance;
  }

  public void currentAssurance(Supplier<Optional<AuthenticationAssurance>> source) {
    this.currentAssurance = source;
  }

  public RolePermissionMapping permissionMapping() {
    return permissionMapping;
  }

  public void permissionMapping(RolePermissionMapping mapping) {
    this.permissionMapping = mapping;
  }

  public Set<RoleName> knownRoles() {
    return Set.copyOf(knownRoles);
  }

  public void addKnownRoles(Collection<RoleName> roles) {
    knownRoles.addAll(roles);
  }

  public WebAuthnConfigurationKeys configurationKeys() {
    return configurationKeys != null ? configurationKeys : new WebAuthnConfigurationKeys();
  }

  public void configurationKeys(WebAuthnConfigurationKeys keys) {
    this.configurationKeys = keys;
  }

  public Clock clock() {
    return clock;
  }

  public void clock(Clock clock) {
    this.clock = clock;
  }
}
