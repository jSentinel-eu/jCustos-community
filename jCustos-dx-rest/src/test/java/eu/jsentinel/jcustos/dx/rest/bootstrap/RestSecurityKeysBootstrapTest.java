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
package eu.jsentinel.jcustos.dx.rest.bootstrap;

import eu.jsentinel.jcustos.accountlifecycle.LoggingNotificationSender;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceLookups;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.roles.VersionBumpingRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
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
import eu.jsentinel.jcustos.dx.diagnostics.DiagnosticReportBuilder;
import eu.jsentinel.jcustos.dx.diagnostics.DiscoveredService;
import eu.jsentinel.jcustos.dx.diagnostics.DuplicateService;
import eu.jsentinel.jcustos.dx.diagnostics.MissingRecommendedService;
import eu.jsentinel.jcustos.dx.diagnostics.SecurityKeyDiagnosticCodes;
import eu.jsentinel.jcustos.dx.diagnostics.ServiceWarning;
import eu.jsentinel.jcustos.dx.diagnostics.WebAuthnDiagnosticContributor;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosStorage;
import eu.jsentinel.jcustos.rest.RestAuthenticationAssurance;
import eu.jsentinel.jcustos.rest.RestDecisionContext;
import eu.jsentinel.jcustos.rest.RestJCustosVersionContext;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
import eu.jsentinel.jcustos.session.SessionMetadata;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;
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
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code RestSecurity.bootstrap().securityKeys(...)} (00.86.00, S9; Architecture-WebAuthn 2.4):
 * the real REST bootstrap refuses to start in STRICT on every misconfiguration of 2.4, boots a
 * correct bundle, wraps the authorization service in the role withholding and reports a
 * missing source of the request assurance.
 */
@DisplayName("RestSecurity.bootstrap().securityKeys(...) - STRICT refuses every misconfiguration of 2.4 (S9)")
class RestSecurityKeysBootstrapTest {

  private static final String RP_ID = "app.example";
  private static final String ORIGIN = "https://app.example";
  private static final RoleName ADMIN = new RoleName("admin");
  private static final UUID NITROKEY = UUID.fromString("ec99db19-cd1f-4c06-a2a9-940f17a6a30b");
  private static final WebAuthnConfigurationKeys NO_KEYS =
      new WebAuthnConfigurationKeys(name -> null, name -> null);

  @TempDir
  Path storageDirectory;

  @BeforeEach
  @AfterEach
  void resetGlobals() {
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
    AuthenticationAssuranceLookups.reset();
    JCustosServiceResolver.setDenyByDefault(false);
    JCustosServiceResolver.setAuthenticationService((AuthenticationService<?, ?>) null);
    JCustosServiceResolver.setAuthorizationService((AuthorizationService<?>) null);
  }

  @Test
  @DisplayName("control: a correct bundle boots STRICT, the role store is decorated and the authorization wrapped")
  void correctBundleBootsStrict() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDirectory)) {
      JCustosRuntime runtime = base(JCustosBootstrapMode.STRICT, storage)
          .securityKeys(bundle(storage, "correct").build(),
              k -> k.configurationKeys(NO_KEYS).currentAssurance(Optional::empty))
          .install();

      assertEquals(List.of(), securityKeyCodes(runtime.warnings()), runtime.warnings().toString());
      assertInstanceOf(VersionBumpingRoleAssignmentStore.class,
          WebAuthnServices.registered().orElseThrow().roleStore());
      assertInstanceOf(WithholdingAuthorizationService.class,
          JCustosServiceResolver.authorizationService());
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
              .securityKeys(bundle(storage, code).build(),
                  k -> k.configurationKeys(NO_KEYS).currentAssurance(Optional::empty))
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
              k -> k.configurationKeys(NO_KEYS).currentAssurance(Optional::empty))
          .install();

      assertEquals(Optional.of(Severity.WARNING),
          severity(runtime.warnings(), SecurityKeyDiagnosticCodes.MDS_STALE));
    }
  }

  @Test
  @DisplayName("without .currentAssurance(...) REST reads the registered RestAuthenticationAssurance: no webauthn/withholding-without-assurance (SC014)")
  void noAssuranceSource() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDirectory)) {
      JCustosRuntime runtime = base(JCustosBootstrapMode.STRICT, storage)
          .securityKeys(bundle(storage, "correct").build(), k -> k.configurationKeys(NO_KEYS))
          .install();

      // until 00.86.00 REST had no source of its own and reported the WARNING
      assertEquals(Optional.empty(), severity(runtime.warnings(),
          SecurityKeyDiagnosticCodes.WITHHOLDING_WITHOUT_ASSURANCE));
      assertTrue(WebAuthnServices.registered().orElseThrow().assurances().isEmpty(),
          "the proofs stay in the application's store");
    }
  }

  @Test
  @DisplayName("the diagnostics report webauthn/withholding-without-assurance while no RestAuthenticationAssurance is installed (SC014)")
  void diagnosticsNameAMissingRestAssurance() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDirectory)) {
      base(JCustosBootstrapMode.STRICT, storage)
          .securityKeys(bundle(storage, "correct").build(), k -> k.configurationKeys(NO_KEYS))
          .install();

      assertTrue(diagnosticCodes().contains(SecurityKeyDiagnosticCodes.WITHHOLDING_WITHOUT_ASSURANCE),
          "no source installed: every key-requiring role stays withheld, the operator is told");

      RestAuthenticationAssurance lookup = new RestAuthenticationAssurance(
          new InMemoryAuthenticationAssuranceStore(), new MetadataResolver(), TenantId.DEFAULT);
      lookup.install();
      try {
        assertFalse(diagnosticCodes().contains(
            SecurityKeyDiagnosticCodes.WITHHOLDING_WITHOUT_ASSURANCE),
            "installed after the bootstrap: the source is there");
      } finally {
        lookup.uninstall();
      }
      assertTrue(diagnosticCodes().contains(SecurityKeyDiagnosticCodes.WITHHOLDING_WITHOUT_ASSURANCE));
    }
  }

  @Test
  @DisplayName("an explicit .currentAssurance(...) is a source: the diagnostics stay silent (SC014)")
  void explicitSourceKeepsTheDiagnosticsSilent() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDirectory)) {
      base(JCustosBootstrapMode.STRICT, storage)
          .securityKeys(bundle(storage, "correct").build(),
              k -> k.configurationKeys(NO_KEYS).currentAssurance(Optional::empty))
          .install();

      assertFalse(diagnosticCodes().contains(
          SecurityKeyDiagnosticCodes.WITHHOLDING_WITHOUT_ASSURANCE));
    }
  }

  /** The codes the WebAuthn diagnostics report now. */
  private static List<String> diagnosticCodes() {
    List<String> codes = new ArrayList<>();
    new WebAuthnDiagnosticContributor().contribute(new DiagnosticReportBuilder() {
      @Override
      public DiagnosticReportBuilder addDiscovered(DiscoveredService entry) {
        return this;
      }

      @Override
      public DiagnosticReportBuilder addMissing(MissingRecommendedService entry) {
        return this;
      }

      @Override
      public DiagnosticReportBuilder addDuplicate(DuplicateService entry) {
        return this;
      }

      @Override
      public DiagnosticReportBuilder addWarning(ServiceWarning warning) {
        codes.add(warning.code());
        return this;
      }
    });
    return codes;
  }

  // ---------------------------------------------------------------------------------------

  /** Boots STRICT green without .securityKeys(...); version store and subject ids configured. */
  private static RestJCustosBootstrap base(JCustosBootstrapMode mode,
                                           EclipseStoreJCustosStorage storage) {
    return RestSecurity.bootstrap()
        .mode(mode)
        .denyByDefault(true)
        .audit(a -> a.logging())
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .subjectResolver(new MetadataResolver())
        .logout(new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class))
        .sessions(s -> s.policy(TimeoutSessionPolicy.secureDefault("/login"))
            .securityVersion(storage.securityVersionStore())
            .subjectIdResolver((String subject) -> SubjectId.of(subject)));
  }

  /** A bundle that is correct except for the misconfiguration named by {@code code}. */
  private static WebAuthnServices.Builder bundle(EclipseStoreJCustosStorage storage, String code) {
    RoleSecurityKeyRule admin = RoleSecurityKeyRule.required(ADMIN, Set.of(NITROKEY));
    String origin = ORIGIN;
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
    RoleAssignmentStore roles = storage.roleAssignmentStore();
    return WebAuthnServices.builder(RP_ID, Set.of(origin))
        .attestationTrustAnchorCount(1)
        .evaluator(SecurityKeyPolicyEvaluator.of(SecurityKeyPolicy.of(List.of(admin))))
        .ceremonies(refusingCeremonies())
        .credentials(inMemory ? new InMemoryWebAuthnCredentialStore() : storage.webAuthnCredentialStore())
        .accountStates(inMemory ? new InMemorySecurityKeyAccountStateStore()
            : storage.securityKeyAccountStateStore())
        .roleStore(roles)
        .signInPaths(paths)
        .notificationSender(new LoggingNotificationSender());
  }

  private static WebAuthnCeremonyService refusingCeremonies() {
    return (WebAuthnCeremonyService) Proxy.newProxyInstance(
        RestSecurityKeysBootstrapTest.class.getClassLoader(),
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

  /**
   * Overrides resolveSessionMetadata and resolveJCustosVersionContext, so the bootstrap reports
   * neither rest/session-lifetime-inert nor rest/security-version-inert.
   */
  private static final class MetadataResolver implements RestSubjectResolver {
    @Override
    public Optional<JCustosSubject> resolveSubject(RestRequest request) {
      return Optional.empty();
    }

    @Override
    public Optional<SessionMetadata> resolveSessionMetadata(RestRequest request) {
      return Optional.empty();
    }

    @Override
    public Optional<RestJCustosVersionContext> resolveJCustosVersionContext(RestRequest request) {
      return Optional.empty();
    }
  }
}
