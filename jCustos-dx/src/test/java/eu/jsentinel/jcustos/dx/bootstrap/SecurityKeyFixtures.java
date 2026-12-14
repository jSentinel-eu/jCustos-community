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

import eu.jsentinel.jcustos.accountlifecycle.LoggingNotificationSender;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialStatusSignInGate;
import eu.jsentinel.jcustos.credential.store.InMemoryCredentialStore;
import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.KeyTransport;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnCeremonyService;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnServices;
import eu.jsentinel.jcustos.credential.webauthn.policy.RoleSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialStore;

import eu.jsentinel.jcustos.logout.SubjectId;

import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Building blocks of the security-key bootstrap tests (00.86.00, S9). No mocks: the stores,
 * policies and gates are the real jCustos implementations; the ceremony service - which the
 * bootstrap never calls - is a JDK dynamic proxy that refuses every call.
 */
final class SecurityKeyFixtures {

  static final String RP_ID = "app.example";
  static final String ORIGIN = "https://app.example";
  static final RoleName ADMIN = new RoleName("admin");
  static final RoleName USER = new RoleName("user");
  static final UUID NITROKEY = UUID.fromString("ec99db19-cd1f-4c06-a2a9-940f17a6a30b");

  private SecurityKeyFixtures() {
  }

  /** A ceremony service the bootstrap must never call. */
  static WebAuthnCeremonyService refusingCeremonies() {
    return (WebAuthnCeremonyService) Proxy.newProxyInstance(
        SecurityKeyFixtures.class.getClassLoader(),
        new Class<?>[] {WebAuthnCeremonyService.class},
        (proxy, method, args) -> switch (method.getName()) {
          case "toString" -> "RefusingCeremonies";
          case "hashCode" -> System.identityHashCode(proxy);
          case "equals" -> proxy == args[0];
          default -> throw new UnsupportedOperationException(
              "the bootstrap must not call " + method.getName());
        });
  }

  /** Sign-in path policies that ask an account gate over the credential store. */
  static SignInPathPolicies gatedPaths() {
    return SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy())
        .signInGate(new CredentialStatusSignInGate(new InMemoryCredentialStore()))
        .build();
  }

  /** {@code admin} needs attested hardware (two Nitrokeys), everyone else is optional. */
  static SecurityKeyPolicy adminHardwarePolicy() {
    return SecurityKeyPolicy.of(List.of(RoleSecurityKeyRule.required(ADMIN, Set.of(NITROKEY))));
  }

  /**
   * A bundle that passes every check: HTTPS origin of the RP ID, a trust anchor, the given
   * stores (persistent in the clean case), an account gate, a notification sender.
   */
  static WebAuthnServices.Builder clean(WebAuthnCredentialStore keys,
                                        SecurityKeyAccountStateStore accounts,
                                        RoleAssignmentStore roles) {
    return bundle(RP_ID, Set.of(ORIGIN), adminHardwarePolicy(), keys, accounts, roles,
        gatedPaths()).notificationSender(new LoggingNotificationSender());
  }

  /**
   * An active, attested Nitrokey of {@code subject} - the key class the admin rule of
   * {@link #adminHardwarePolicy()} accepts.
   */
  static WebAuthnCredentialRecord nitrokey(SubjectId subject, UserHandle handle, int number,
                                           Instant at) {
    byte[] id = ("credential-" + subject.value() + "-" + number).getBytes(StandardCharsets.US_ASCII);
    byte[] publicKey = new byte[77];
    Arrays.fill(publicKey, (byte) number);
    return new WebAuthnCredentialRecord(TenantId.DEFAULT, subject, RP_ID, new CredentialId(id),
        handle, publicKey, 0, Optional.of(NITROKEY), Set.of(KeyTransport.USB), "packed",
        AttestationTrust.TRUSTED_ANCHOR, Optional.of(true), true, false, false, "key " + number,
        KeyStatus.ACTIVE, at, Optional.empty(), 0L);
  }

  static WebAuthnServices.Builder bundle(String rpId, Set<String> origins,
                                         SecurityKeyPolicy policy,
                                         WebAuthnCredentialStore keys,
                                         SecurityKeyAccountStateStore accounts,
                                         RoleAssignmentStore roles,
                                         SignInPathPolicies paths) {
    return WebAuthnServices.builder(rpId, origins)
        .attestationTrustAnchorCount(1)
        .evaluator(SecurityKeyPolicyEvaluator.of(policy))
        .ceremonies(refusingCeremonies())
        .credentials(keys)
        .accountStates(accounts)
        .roleStore(roles)
        .signInPaths(paths);
  }
}
