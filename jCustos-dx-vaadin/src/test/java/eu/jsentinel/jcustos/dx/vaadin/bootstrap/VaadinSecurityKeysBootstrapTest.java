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
package eu.jsentinel.jcustos.dx.vaadin.bootstrap;

import eu.jsentinel.jcustos.accountlifecycle.LoggingNotificationSender;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.roles.VersionBumpingRoleAssignmentStore;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialStatusSignInGate;
import eu.jsentinel.jcustos.credential.store.InMemoryCredentialStore;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnCeremonyService;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnConfigurationKeys;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnServices;
import eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass;
import eu.jsentinel.jcustos.credential.webauthn.policy.RoleSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.requirement.WithholdingAuthorizationService;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemorySecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemoryWebAuthnCredentialStore;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.diagnostics.SecurityKeyDiagnosticCodes;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.dx.vaadin.routes.SecureRouteDiscovery;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosStorage;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.lang.reflect.Proxy;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code VaadinSecurity.bootstrap().securityKeys(...)} (00.86.00, S9; Architecture-WebAuthn 2.4):
 * the real Vaadin bootstrap refuses to start in STRICT on every misconfiguration of 2.4, and for
 * a correct bundle publishes the assurance store to {@code VaadinAuthenticationAssurance} (the
 * store the sign-in of S4a and the security-key components of S4b record proofs in), takes
 * {@code VaadinAuthenticationAssurance::current} as the source of the role withholding, wraps
 * the authorization service and registers the bundle.
 */
@DisplayName("VaadinSecurity.bootstrap().securityKeys(...) - STRICT and the Vaadin wiring (S9)")
class VaadinSecurityKeysBootstrapTest {

  private static final String RP_ID = "app.example";
  private static final RoleName ADMIN = new RoleName("admin");
  private static final UUID NITROKEY = UUID.fromString("ec99db19-cd1f-4c06-a2a9-940f17a6a30b");
  private static final WebAuthnConfigurationKeys NO_KEYS =
      new WebAuthnConfigurationKeys(name -> null, name -> null);

  @TempDir
  Path storageDirectory;

  @BeforeEach
  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    VaadinAuthenticationAssurance.reset();
  }

  @Test
  @DisplayName("control: a correct bundle boots STRICT; a new in-memory assurance store is published and used for the withholding")
  void correctBundleBootsStrict() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDirectory)) {
      JCustosRuntime runtime = base(JCustosBootstrapMode.STRICT, storage)
          .securityKeys(bundle(storage, "correct").build(), k -> k.configurationKeys(NO_KEYS))
          .install();

      assertEquals(List.of(SecurityKeyDiagnosticCodes.ASSURANCE_CLEANUP_NOT_INSTALLED),
          securityKeyCodes(runtime.warnings()), runtime.warnings().toString());
      // RF02: a WARNING since the exit review of 00.86.00 - and still no reason to refuse STRICT
      assertEquals(Optional.of(Severity.WARNING), severity(runtime.warnings(),
          SecurityKeyDiagnosticCodes.ASSURANCE_CLEANUP_NOT_INSTALLED));
      assertEquals(AuthenticationAssuranceStore.DEFAULT_MAX_SESSION_LIFETIME,
          ((InMemoryAuthenticationAssuranceStore) VaadinAuthenticationAssurance.store()
              .orElseThrow()).maxSessionLifetime(),
          "the default store is bounded by the secure default session lifetime");
      AuthenticationAssuranceStore published = VaadinAuthenticationAssurance.store().orElseThrow();
      assertInstanceOf(InMemoryAuthenticationAssuranceStore.class, published);
      WebAuthnServices registered = WebAuthnServices.registered().orElseThrow();
      assertEquals(Optional.of(published), registered.assurances());
      assertInstanceOf(VersionBumpingRoleAssignmentStore.class, registered.roleStore());
      assertInstanceOf(WithholdingAuthorizationService.class,
          JCustosServiceResolver.authorizationService());
      assertTrue(runtime.services().stream().anyMatch(s ->
          AuthenticationAssuranceStore.class.equals(s.spi()) && s.defaulted()
              && "bootstrap-default".equals(s.source())), runtime.services().toString());
    }
  }

  @Test
  @DisplayName("RF02: the default assurance store is bounded by the configured absolute session lifetime")
  void defaultStoreFollowsTheConfiguredLifetime() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDirectory)) {
      base(JCustosBootstrapMode.DEVELOPMENT, storage)
          .sessions(s -> s.absoluteLifetime(Duration.ofHours(30)))
          .securityKeys(bundle(storage, "correct").build(), k -> k.configurationKeys(NO_KEYS))
          .install();

      InMemoryAuthenticationAssuranceStore published = assertInstanceOf(
          InMemoryAuthenticationAssuranceStore.class,
          VaadinAuthenticationAssurance.store().orElseThrow());
      assertEquals(Duration.ofHours(30), published.maxSessionLifetime());
    }
  }

  @Test
  @DisplayName("the bundle's assurance store wins over a store published before")
  void bundleAssuranceStoreWins() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDirectory)) {
      VaadinAuthenticationAssurance.useStore(new InMemoryAuthenticationAssuranceStore());
      InMemoryAuthenticationAssuranceStore own = new InMemoryAuthenticationAssuranceStore();
      base(JCustosBootstrapMode.STRICT, storage)
          .securityKeys(bundle(storage, "correct").assurances(own).build(),
              k -> k.configurationKeys(NO_KEYS))
          .install();

      assertSame(own, VaadinAuthenticationAssurance.store().orElseThrow());
    }
  }

  @Test
  @DisplayName("a store published before the bootstrap is kept when the bundle has none")
  void publishedStoreKept() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDirectory)) {
      InMemoryAuthenticationAssuranceStore published = new InMemoryAuthenticationAssuranceStore();
      VaadinAuthenticationAssurance.useStore(published);
      base(JCustosBootstrapMode.STRICT, storage)
          .securityKeys(bundle(storage, "correct").build(), k -> k.configurationKeys(NO_KEYS))
          .install();

      assertSame(published, VaadinAuthenticationAssurance.store().orElseThrow());
      assertEquals(Optional.of(published),
          WebAuthnServices.registered().orElseThrow().assurances());
    }
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {
      SecurityKeyDiagnosticCodes.RP_ID_ORIGIN_MISMATCH,
      SecurityKeyDiagnosticCodes.INSECURE_ORIGIN,
      SecurityKeyDiagnosticCodes.IN_MEMORY_STORE,
      SecurityKeyDiagnosticCodes.REQUIRED_ROLE_WITHOUT_ALLOWLIST,
      SecurityKeyDiagnosticCodes.POLICY_CONFLICT,
      SecurityKeyDiagnosticCodes.SIGN_IN_GATE_ALLOW_ALL})
  @DisplayName("STRICT refuses the misconfiguration with its code as the only ERROR")
  void strictRefuses(String code) {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDirectory)) {
      JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
          () -> base(JCustosBootstrapMode.STRICT, storage)
              .securityKeys(bundle(storage, code).build(), k -> k.configurationKeys(NO_KEYS))
              .install());

      assertEquals(List.of(code), errorCodes(refused.warnings()), refused.warnings().toString());
    }
  }

  @Test
  @DisplayName("STRICT boots with a stale metadata BLOB: webauthn/mds-stale is a WARNING")
  void mdsStaleBoots() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDirectory)) {
      JCustosRuntime runtime = base(JCustosBootstrapMode.STRICT, storage)
          .securityKeys(bundle(storage, SecurityKeyDiagnosticCodes.MDS_STALE).build(),
              k -> k.configurationKeys(NO_KEYS))
          .install();

      assertEquals(Optional.of(Severity.WARNING),
          severity(runtime.warnings(), SecurityKeyDiagnosticCodes.MDS_STALE));
    }
  }

  // ---------------------------------------------------------------------------------------

  /** A bootstrap that boots STRICT green without .securityKeys(...). */
  private static VaadinJCustosBootstrap base(JCustosBootstrapMode mode,
                                             EclipseStoreJCustosStorage storage) {
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    return VaadinSecurity.bootstrap()
        .mode(mode)
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .audit(a -> a.logging())
        .logout(new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class))
        .denyByDefault(true)
        .discoverSecureRoutes(new NoRoutesDiscovery())
        .sessions(s -> s.subjectIdResolver((String subject) -> SubjectId.of(subject))
            .securityVersion(storage.securityVersionStore()));
  }

  /** A bundle that is correct except for the misconfiguration named by {@code code}. */
  private static WebAuthnServices.Builder bundle(EclipseStoreJCustosStorage storage, String code) {
    RoleSecurityKeyRule admin = RoleSecurityKeyRule.required(ADMIN, Set.of(NITROKEY));
    String origin = "https://app.example";
    SignInPathPolicies paths = SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy())
        .signInGate(new CredentialStatusSignInGate(new InMemoryCredentialStore()))
        .build();
    boolean inMemory = false;
    switch (code) {
      case SecurityKeyDiagnosticCodes.RP_ID_ORIGIN_MISMATCH -> origin = "https://other.example";
      case SecurityKeyDiagnosticCodes.INSECURE_ORIGIN -> origin = "http://app.example";
      case SecurityKeyDiagnosticCodes.IN_MEMORY_STORE -> inMemory = true;
      case SecurityKeyDiagnosticCodes.REQUIRED_ROLE_WITHOUT_ALLOWLIST ->
          admin = admin.withAcceptedKeys(new AcceptedKeyClass.DeviceBound());
      case SecurityKeyDiagnosticCodes.POLICY_CONFLICT -> admin = admin.withRecoveryCodesAllowed(true);
      case SecurityKeyDiagnosticCodes.SIGN_IN_GATE_ALLOW_ALL ->
          paths = SignInPathPolicies.of(new InMemoryLoginAttemptPolicy());
      case SecurityKeyDiagnosticCodes.MDS_STALE ->
          admin = admin.withAcceptedKeys(new AcceptedKeyClass.AttestedHardware(Set.of(NITROKEY), true));
      default -> {
        // the correct bundle
      }
    }
    return WebAuthnServices.builder(RP_ID, Set.of(origin))
        .attestationTrustAnchorCount(1)
        .evaluator(SecurityKeyPolicyEvaluator.of(SecurityKeyPolicy.of(List.of(admin))))
        .ceremonies(refusingCeremonies())
        .credentials(inMemory ? new InMemoryWebAuthnCredentialStore() : storage.webAuthnCredentialStore())
        .accountStates(inMemory ? new InMemorySecurityKeyAccountStateStore()
            : storage.securityKeyAccountStateStore())
        .roleStore(storage.roleAssignmentStore())
        .signInPaths(paths)
        .notificationSender(new LoggingNotificationSender());
  }

  private static WebAuthnCeremonyService refusingCeremonies() {
    return (WebAuthnCeremonyService) Proxy.newProxyInstance(
        VaadinSecurityKeysBootstrapTest.class.getClassLoader(),
        new Class<?>[] {WebAuthnCeremonyService.class},
        (proxy, method, args) -> switch (method.getName()) {
          case "toString" -> "RefusingCeremonies";
          case "hashCode" -> System.identityHashCode(proxy);
          case "equals" -> proxy == args[0];
          default -> throw new UnsupportedOperationException(method.getName());
        });
  }

  private static List<String> securityKeyCodes(List<JCustosBootstrapWarning> warnings) {
    return warnings.stream().map(JCustosBootstrapWarning::code)
        .filter(code -> code.startsWith("webauthn/") || code.startsWith("totp/")).toList();
  }

  private static List<String> errorCodes(List<JCustosBootstrapWarning> warnings) {
    return warnings.stream().filter(w -> w.severity() == Severity.ERROR)
        .map(JCustosBootstrapWarning::code).toList();
  }

  private static Optional<Severity> severity(List<JCustosBootstrapWarning> warnings, String code) {
    return warnings.stream().filter(w -> code.equals(w.code()))
        .map(JCustosBootstrapWarning::severity).findFirst();
  }

  /** A discovery without findings - keeps the deny-by-default cross-check out of the picture. */
  private static final class NoRoutesDiscovery implements SecureRouteDiscovery {
    @Override
    public Stream<String> discoverPolicyNames() {
      return Stream.empty();
    }
  }
}
