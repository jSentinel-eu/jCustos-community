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

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.InMemoryAuditEventStore;
import eu.jsentinel.jcustos.audit.SecurityKeyRequirementAdded;
import eu.jsentinel.jcustos.audit.StoreBackedJCustosAuditService;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.roles.InMemoryRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.RoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.roles.StaticRoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.StoreBackedRoleAuthorizationService;
import eu.jsentinel.jcustos.authorization.api.roles.VersionBumpingRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnConfigurationKeys;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnServices;
import eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass;
import eu.jsentinel.jcustos.credential.webauthn.policy.RoleSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemorySecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemoryWebAuthnCredentialStore;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountState;
import eu.jsentinel.jcustos.credential.webauthn.requirement.WithholdingAuthorizationService;
import eu.jsentinel.jcustos.dx.diagnostics.DiagnosticReportBuilder;
import eu.jsentinel.jcustos.dx.diagnostics.DiscoveredService;
import eu.jsentinel.jcustos.dx.diagnostics.DuplicateService;
import eu.jsentinel.jcustos.dx.diagnostics.MissingRecommendedService;
import eu.jsentinel.jcustos.dx.diagnostics.SecurityKeyDiagnosticCodes;
import eu.jsentinel.jcustos.dx.diagnostics.ServiceWarning;
import eu.jsentinel.jcustos.dx.diagnostics.WebAuthnDiagnosticContributor;
import eu.jsentinel.jcustos.dx.internal.AbstractJCustosBootstrap;
import eu.jsentinel.jcustos.dx.internal.SecurityKeyCheckInputs;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.net.EndpointSecurity;
import eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosStorage;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.stream.Stream;

import static eu.jsentinel.jcustos.dx.bootstrap.SecurityKeyFixtures.ADMIN;
import static eu.jsentinel.jcustos.dx.bootstrap.SecurityKeyFixtures.NITROKEY;
import static eu.jsentinel.jcustos.dx.bootstrap.SecurityKeyFixtures.ORIGIN;
import static eu.jsentinel.jcustos.dx.bootstrap.SecurityKeyFixtures.RP_ID;
import static eu.jsentinel.jcustos.dx.bootstrap.SecurityKeyFixtures.USER;
import static eu.jsentinel.jcustos.dx.bootstrap.SecurityKeyFixtures.adminHardwarePolicy;
import static eu.jsentinel.jcustos.dx.bootstrap.SecurityKeyFixtures.bundle;
import static eu.jsentinel.jcustos.dx.bootstrap.SecurityKeyFixtures.gatedPaths;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code .securityKeys(services, config)} (00.86.00, S9; Architecture-WebAuthn 2.4): the
 * bootstrap checks the bundle, refuses every misconfiguration of 2.4 in STRICT (only
 * {@code webauthn/mds-stale} stays a warning), puts the version-raising decorator with the
 * requirement tracker in front of the role store, wraps the authorization service in the role
 * withholding and registers the bundle.
 */
@DisplayName(".securityKeys(...) - checks, STRICT and wiring (S9)")
class SecurityKeyBootstrapTest {

  private static final SubjectIdResolver<String> SUBJECT_IDS = SubjectId::of;

  private static final WebAuthnConfigurationKeys NO_KEYS =
      new WebAuthnConfigurationKeys(name -> null, name -> null);

  @TempDir
  Path storageDirectory;

  @BeforeEach
  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
    SecurityKeyCheckInputs.reset();
    System.clearProperty(EndpointSecurity.DEV_MODE_PROPERTY);
  }

  // ---------------------------------------------------------------------------------------
  // the clean bundle

  @Test
  @DisplayName("control: a bundle with persistent stores, HTTPS origin and account gate boots STRICT without a finding")
  void cleanBundleBootsStrict() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDirectory)) {
      RoleAssignmentStore roleStore = storage.roleAssignmentStore();
      JCustosVersionStore versionStore = storage.securityVersionStore();
      WebAuthnServices services = SecurityKeyFixtures.clean(storage.webAuthnCredentialStore(),
          storage.securityKeyAccountStateStore(), roleStore).build();

      JCustosRuntime runtime = new TestBootstrap()
          .mode(JCustosBootstrapMode.STRICT)
          .sessions(s -> s.securityVersion(versionStore).subjectIdResolver(SUBJECT_IDS))
          .securityKeys(services, k -> k.configurationKeys(NO_KEYS)
              .currentAssurance(Optional::empty))
          .install();

      assertEquals(List.of(), webauthnFindings(runtime.warnings()));
      WebAuthnServices registered = WebAuthnServices.registered().orElseThrow();
      VersionBumpingRoleAssignmentStore decorated =
          assertInstanceOf(VersionBumpingRoleAssignmentStore.class, registered.roleStore());
      assertSame(roleStore, decorated.delegate());
      assertSame(versionStore, decorated.versionStore());
      assertSame(services.ceremonies(), registered.ceremonies());
      assertTrue(hasService(runtime, WebAuthnServices.class, "bootstrap-security-keys"));
      assertTrue(hasService(runtime, RoleAssignmentStore.class, "bootstrap-security-keys"));
    }
  }

  // ---------------------------------------------------------------------------------------
  // Architecture 2.4: every misconfiguration refuses STRICT

  static Stream<Object[]> misconfigurations() {
    return Stream.of(
        new Object[] {SecurityKeyDiagnosticCodes.RP_ID_ORIGIN_MISMATCH,
            (Supplier<WebAuthnServices>) () -> bundle(RP_ID, Set.of("https://other.example"),
                adminHardwarePolicy(), persistentKeys(), persistentAccounts(), roles(),
                gatedPaths()).build()},
        new Object[] {SecurityKeyDiagnosticCodes.INSECURE_ORIGIN,
            (Supplier<WebAuthnServices>) () -> bundle(RP_ID, Set.of("http://app.example"),
                adminHardwarePolicy(), persistentKeys(), persistentAccounts(), roles(),
                gatedPaths()).build()},
        new Object[] {SecurityKeyDiagnosticCodes.IN_MEMORY_STORE,
            (Supplier<WebAuthnServices>) () -> bundle(RP_ID, Set.of(ORIGIN),
                adminHardwarePolicy(), new InMemoryWebAuthnCredentialStore(),
                new InMemorySecurityKeyAccountStateStore(), roles(), gatedPaths()).build()},
        new Object[] {SecurityKeyDiagnosticCodes.REQUIRED_ROLE_WITHOUT_ALLOWLIST,
            (Supplier<WebAuthnServices>) () -> bundle(RP_ID, Set.of(ORIGIN),
                SecurityKeyPolicy.of(List.of(RoleSecurityKeyRule.required(ADMIN, Set.of(NITROKEY))
                    .withAcceptedKeys(new AcceptedKeyClass.DeviceBound()))),
                persistentKeys(), persistentAccounts(), roles(), gatedPaths()).build()},
        new Object[] {SecurityKeyDiagnosticCodes.POLICY_CONFLICT,
            (Supplier<WebAuthnServices>) () -> bundle(RP_ID, Set.of(ORIGIN),
                SecurityKeyPolicy.of(List.of(RoleSecurityKeyRule.required(ADMIN, Set.of(NITROKEY))
                    .withRecoveryCodesAllowed(true))),
                persistentKeys(), persistentAccounts(), roles(), gatedPaths()).build()},
        new Object[] {SecurityKeyDiagnosticCodes.SIGN_IN_GATE_ALLOW_ALL,
            (Supplier<WebAuthnServices>) () -> bundle(RP_ID, Set.of(ORIGIN),
                adminHardwarePolicy(), persistentKeys(), persistentAccounts(), roles(),
                SignInPathPolicies.of(new InMemoryLoginAttemptPolicy())).build()});
  }

  /** Storage of the current misconfiguration case; closed after each case by {@link #reset()}. */
  private static EclipseStoreJCustosStorage openStorage;

  private static eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialStore persistentKeys() {
    return openStorage.webAuthnCredentialStore();
  }

  private static eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountStateStore persistentAccounts() {
    return openStorage.securityKeyAccountStateStore();
  }

  private static RoleAssignmentStore roles() {
    return openStorage.roleAssignmentStore();
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("misconfigurations")
  @DisplayName("STRICT refuses each misconfiguration of Architecture 2.4 with its code as the only ERROR")
  void strictRefuses(String code, Supplier<WebAuthnServices> misconfigured) {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDirectory)) {
      openStorage = storage;
      JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
          () -> strict(storage).securityKeys(misconfigured.get(),
              k -> k.configurationKeys(NO_KEYS).currentAssurance(Optional::empty)).install());

      assertEquals(List.of(code), errorCodes(refused.warnings()), refused.warnings().toString());
    } finally {
      openStorage = null;
    }
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("misconfigurations")
  @DisplayName("DEVELOPMENT boots with each misconfiguration and still reports it")
  void developmentReports(String code, Supplier<WebAuthnServices> misconfigured) {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDirectory)) {
      openStorage = storage;
      JCustosRuntime runtime = new TestBootstrap()
          .mode(JCustosBootstrapMode.DEVELOPMENT)
          .sessions(s -> s.securityVersion(storage.securityVersionStore()).subjectIdResolver(SUBJECT_IDS))
          .securityKeys(misconfigured.get(), k -> k.configurationKeys(NO_KEYS)
              .currentAssurance(Optional::empty))
          .install();

      assertTrue(severity(runtime.warnings(), code).isPresent(), runtime.warnings().toString());
      assertTrue(errorCodes(runtime.warnings()).isEmpty(), runtime.warnings().toString());
    } finally {
      openStorage = null;
    }
  }

  @Test
  @DisplayName("RF05: an in-memory recovery-code store refuses STRICT with webauthn/in-memory-store, the persistent one boots")
  void inMemoryRecoveryCodeStoreRefusesStrict() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDirectory)) {
      WebAuthnServices volatileCodes = bundle(RP_ID, Set.of(ORIGIN), adminHardwarePolicy(),
          storage.webAuthnCredentialStore(), storage.securityKeyAccountStateStore(),
          storage.roleAssignmentStore(), gatedPaths())
          .recoveryCodes(new InMemorySingleUseTokenStore<RecoveryCodeRecord>())
          .build();

      JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
          () -> strict(storage).securityKeys(volatileCodes,
              k -> k.configurationKeys(NO_KEYS).currentAssurance(Optional::empty)).install());

      assertEquals(List.of(SecurityKeyDiagnosticCodes.IN_MEMORY_STORE),
          errorCodes(refused.warnings()), refused.warnings().toString());
      String message = warning(refused.warnings(), SecurityKeyDiagnosticCodes.IN_MEMORY_STORE)
          .orElseThrow().message();
      assertTrue(message.contains("recovery codes (InMemorySingleUseTokenStore)"), message);
    }
    JCustosServiceResolver.resetAll();
    SecurityKeyCheckInputs.reset();
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDirectory)) {
      WebAuthnServices durableCodes = bundle(RP_ID, Set.of(ORIGIN), adminHardwarePolicy(),
          storage.webAuthnCredentialStore(), storage.securityKeyAccountStateStore(),
          storage.roleAssignmentStore(), gatedPaths())
          .recoveryCodes(storage.recoveryCodeStore())
          .build();

      JCustosRuntime runtime = strict(storage)
          .securityKeys(durableCodes,
              k -> k.configurationKeys(NO_KEYS).currentAssurance(Optional::empty))
          .install();

      assertEquals(Optional.empty(),
          severity(runtime.warnings(), SecurityKeyDiagnosticCodes.IN_MEMORY_STORE));
      assertTrue(WebAuthnServices.registered().orElseThrow().recoveryCodes().isPresent());
    }
  }

  @Test
  @DisplayName("STRICT with a stale metadata BLOB boots: webauthn/mds-stale stays a WARNING")
  void mdsStaleIsNotAnError() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDirectory)) {
      SecurityKeyPolicy consultsMds = SecurityKeyPolicy.of(List.of(
          RoleSecurityKeyRule.required(ADMIN, Set.of(NITROKEY))
              .withAcceptedKeys(new AcceptedKeyClass.AttestedHardware(Set.of(NITROKEY), true))));
      Instant now = Instant.parse("2026-12-14T10:00:00Z");
      WebAuthnServices stale = bundle(RP_ID, Set.of(ORIGIN), consultsMds,
          storage.webAuthnCredentialStore(), storage.securityKeyAccountStateStore(),
          storage.roleAssignmentStore(), gatedPaths())
          .metadataNextUpdate(now.minus(1, ChronoUnit.DAYS)).build();

      JCustosRuntime runtime = strict(storage)
          .securityKeys(stale, k -> k.configurationKeys(NO_KEYS).currentAssurance(Optional::empty)
              .clock(Clock.fixed(now, ZoneOffset.UTC)))
          .install();

      assertEquals(Optional.of(Severity.WARNING),
          severity(runtime.warnings(), SecurityKeyDiagnosticCodes.MDS_STALE));
    }
  }

  @Test
  @DisplayName("a current metadata BLOB is no finding; none at all is webauthn/mds-stale")
  void mdsCurrentAndMissing() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDirectory)) {
      SecurityKeyPolicy consultsMds = SecurityKeyPolicy.of(List.of(
          RoleSecurityKeyRule.required(ADMIN, Set.of(NITROKEY))
              .withAcceptedKeys(new AcceptedKeyClass.AttestedHardware(Set.of(NITROKEY), true))));
      Instant now = Instant.parse("2026-12-14T10:00:00Z");
      WebAuthnServices.Builder base = bundle(RP_ID, Set.of(ORIGIN), consultsMds,
          storage.webAuthnCredentialStore(), storage.securityKeyAccountStateStore(),
          storage.roleAssignmentStore(), gatedPaths());

      JCustosRuntime current = strict(storage)
          .securityKeys(base.metadataNextUpdate(now.plus(1, ChronoUnit.DAYS)).build(),
              k -> k.configurationKeys(NO_KEYS).currentAssurance(Optional::empty)
                  .clock(Clock.fixed(now, ZoneOffset.UTC)))
          .install();
      assertEquals(Optional.empty(), severity(current.warnings(), SecurityKeyDiagnosticCodes.MDS_STALE));

      JCustosServiceResolver.resetAll();
      WebAuthnServices none = bundle(RP_ID, Set.of(ORIGIN), consultsMds,
          storage.webAuthnCredentialStore(), storage.securityKeyAccountStateStore(),
          storage.roleAssignmentStore(), gatedPaths()).build();
      JCustosRuntime missing = strict(storage)
          .securityKeys(none, k -> k.configurationKeys(NO_KEYS).currentAssurance(Optional::empty))
          .install();
      assertEquals(Optional.of(Severity.WARNING),
          severity(missing.warnings(), SecurityKeyDiagnosticCodes.MDS_STALE));
    }
  }

  // ---------------------------------------------------------------------------------------
  // severities by mode

  @Nested
  @DisplayName("severity by mode")
  class SeverityByMode {

    @ParameterizedTest(name = "{0}")
    @EnumSource(JCustosBootstrapMode.class)
    @DisplayName("webauthn/in-memory-store: ERROR in STRICT, WARNING in PRODUCTION, INFO otherwise")
    void inMemoryStore(JCustosBootstrapMode mode) {
      Severity expected = switch (mode) {
        case STRICT -> Severity.ERROR;
        case PRODUCTION -> Severity.WARNING;
        default -> Severity.INFO;
      };
      List<JCustosBootstrapWarning> warnings = installCollecting(mode,
          bundle(RP_ID, Set.of(ORIGIN), adminHardwarePolicy(), new InMemoryWebAuthnCredentialStore(),
              new InMemorySecurityKeyAccountStateStore(), new InMemoryRoleAssignmentStore(),
              gatedPaths()).build());
      assertEquals(Optional.of(expected), severity(warnings, SecurityKeyDiagnosticCodes.IN_MEMORY_STORE));
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(JCustosBootstrapMode.class)
    @DisplayName("webauthn/rp-id-origin-mismatch: ERROR in STRICT and PRODUCTION, WARNING otherwise")
    void mismatch(JCustosBootstrapMode mode) {
      Severity expected = mode == JCustosBootstrapMode.STRICT || mode == JCustosBootstrapMode.PRODUCTION
          ? Severity.ERROR : Severity.WARNING;
      List<JCustosBootstrapWarning> warnings = installCollecting(mode,
          bundle(RP_ID, Set.of("https://evil.example"), adminHardwarePolicy(),
              new InMemoryWebAuthnCredentialStore(), new InMemorySecurityKeyAccountStateStore(),
              new InMemoryRoleAssignmentStore(), gatedPaths()).build());
      assertEquals(Optional.of(expected),
          severity(warnings, SecurityKeyDiagnosticCodes.RP_ID_ORIGIN_MISMATCH));
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(JCustosBootstrapMode.class)
    @DisplayName("webauthn/sign-in-gate-allow-all: ERROR in STRICT, WARNING otherwise")
    void gate(JCustosBootstrapMode mode) {
      Severity expected = mode == JCustosBootstrapMode.STRICT ? Severity.ERROR : Severity.WARNING;
      List<JCustosBootstrapWarning> warnings = installCollecting(mode,
          bundle(RP_ID, Set.of(ORIGIN), adminHardwarePolicy(),
              new InMemoryWebAuthnCredentialStore(), new InMemorySecurityKeyAccountStateStore(),
              new InMemoryRoleAssignmentStore(),
              SignInPathPolicies.of(new InMemoryLoginAttemptPolicy())).build());
      assertEquals(Optional.of(expected),
          severity(warnings, SecurityKeyDiagnosticCodes.SIGN_IN_GATE_ALLOW_ALL));
    }

    @Test
    @DisplayName("http://localhost: INFO in DEVELOPMENT with -Djcustos.dev=true, ERROR in STRICT; refused without the flag")
    void loopbackOrigin() {
      WebAuthnServices localhost = bundle("localhost", Set.of("http://localhost:8080"),
          adminHardwarePolicy(), new InMemoryWebAuthnCredentialStore(),
          new InMemorySecurityKeyAccountStateStore(), new InMemoryRoleAssignmentStore(),
          gatedPaths()).build();

      assertEquals(Optional.of(Severity.WARNING), severity(
          installCollecting(JCustosBootstrapMode.DEVELOPMENT, localhost),
          SecurityKeyDiagnosticCodes.INSECURE_ORIGIN), "without -Djcustos.dev=true");

      System.setProperty(EndpointSecurity.DEV_MODE_PROPERTY, "true");
      assertEquals(Optional.of(Severity.INFO), severity(
          installCollecting(JCustosBootstrapMode.DEVELOPMENT, localhost),
          SecurityKeyDiagnosticCodes.INSECURE_ORIGIN));
      assertEquals(Optional.of(Severity.ERROR), severity(
          installCollecting(JCustosBootstrapMode.STRICT, localhost),
          SecurityKeyDiagnosticCodes.INSECURE_ORIGIN));
      assertEquals(Optional.empty(), severity(
          installCollecting(JCustosBootstrapMode.STRICT, localhost),
          SecurityKeyDiagnosticCodes.RP_ID_ORIGIN_MISMATCH));
    }

    @Test
    @DisplayName("an origin that is not scheme://host[:port] and a malformed RP ID are BROKEN")
    void malformed() {
      List<JCustosBootstrapWarning> warnings = installCollecting(JCustosBootstrapMode.PRODUCTION,
          bundle("App.Example:443", Set.of("https://app.example/login"), adminHardwarePolicy(),
              new InMemoryWebAuthnCredentialStore(), new InMemorySecurityKeyAccountStateStore(),
              new InMemoryRoleAssignmentStore(), gatedPaths()).build());
      assertEquals(Optional.of(Severity.ERROR), severity(warnings, SecurityKeyDiagnosticCodes.INVALID_RP_ID));
      assertEquals(Optional.of(Severity.ERROR), severity(warnings, SecurityKeyDiagnosticCodes.INVALID_ORIGIN));
    }

    @Test
    @DisplayName("attested hardware without a trust anchor is an ERROR in STRICT and PRODUCTION")
    void noTrustAnchor() {
      List<JCustosBootstrapWarning> warnings = installCollecting(JCustosBootstrapMode.PRODUCTION,
          bundle(RP_ID, Set.of(ORIGIN), adminHardwarePolicy(),
              new InMemoryWebAuthnCredentialStore(), new InMemorySecurityKeyAccountStateStore(),
              new InMemoryRoleAssignmentStore(), gatedPaths())
              .attestationTrustAnchorCount(0).build());
      assertEquals(Optional.of(Severity.ERROR),
          severity(warnings, SecurityKeyDiagnosticCodes.ATTESTED_HARDWARE_WITHOUT_TRUST_ANCHOR));
    }

    @Test
    @DisplayName("a TOTP conflict is reported as totp/policy-conflict")
    void totpConflict() {
      SecurityKeyPolicy totpOnHardware = SecurityKeyPolicy.of(List.of(
          RoleSecurityKeyRule.required(ADMIN, Set.of(NITROKEY)).withAcceptedSecondFactors(
              Set.of(eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorKind.SECURITY_KEY,
                  eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorKind.TOTP))));
      List<JCustosBootstrapWarning> warnings = installCollecting(JCustosBootstrapMode.STRICT,
          bundle(RP_ID, Set.of(ORIGIN), totpOnHardware,
              new InMemoryWebAuthnCredentialStore(), new InMemorySecurityKeyAccountStateStore(),
              new InMemoryRoleAssignmentStore(), gatedPaths()).build());
      assertEquals(Optional.of(Severity.ERROR), severity(warnings, "totp/policy-conflict"));
    }
  }

  // ---------------------------------------------------------------------------------------
  // advisory findings

  @Test
  @DisplayName("S5c-D2: a requiring role implied by a role of the hierarchy is a WARNING, also in STRICT - without listing the roles")
  void requiringRoleImplied() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDirectory)) {
      RoleName superuser = new RoleName("superuser");
      JCustosRuntime runtime = strict(storage)
          .roles(r -> r.hierarchy(StaticRoleHierarchy.builder()
              .role(superuser).inheritsFrom(ADMIN)
              .role(ADMIN).inheritsFrom(USER)
              .build()))
          .securityKeys(SecurityKeyFixtures.clean(storage.webAuthnCredentialStore(),
                  storage.securityKeyAccountStateStore(), storage.roleAssignmentStore()).build(),
              k -> k.configurationKeys(NO_KEYS).currentAssurance(Optional::empty))
          .install();

      JCustosBootstrapWarning finding = warning(runtime.warnings(),
          SecurityKeyDiagnosticCodes.REQUIRING_ROLE_IMPLIED).orElseThrow();
      assertEquals(Severity.WARNING, finding.severity());
      assertTrue(finding.message().contains("'superuser' implies 'admin'"), finding.message());
      assertFalse(finding.message().contains("'user' implies"), finding.message());
    }
  }

  @Test
  @DisplayName("S5c-D2, the typical setup: 'superuser inheritsFrom admin' with a rule for admin only warns")
  void requiringRoleImpliedTypicalSetup() {
    List<JCustosBootstrapWarning> warnings = new TestBootstrap()
        .roles(r -> r.hierarchy(StaticRoleHierarchy.builder()
            .role(new RoleName("superuser")).inheritsFrom(ADMIN).build()))
        .sessions(s -> s.securityVersion(new InMemoryJCustosVersionStore()).subjectIdResolver(SUBJECT_IDS))
        .securityKeys(cleanInMemory(), k -> k.configurationKeys(NO_KEYS))
        .install().warnings();
    assertEquals(Optional.of(Severity.WARNING),
        severity(warnings, SecurityKeyDiagnosticCodes.REQUIRING_ROLE_IMPLIED));
  }

  @Test
  @DisplayName("knownRoles(...) supplements a hierarchy that cannot enumerate its roles")
  void knownRolesSupplementAnOpaqueHierarchy() {
    RoleName superuser = new RoleName("superuser");
    RoleHierarchy opaque = held -> superuser.equals(held) ? Set.of(held, ADMIN) : Set.of(held);

    List<JCustosBootstrapWarning> silent = new TestBootstrap()
        .roles(r -> r.hierarchy(opaque))
        .sessions(s -> s.securityVersion(new InMemoryJCustosVersionStore()).subjectIdResolver(SUBJECT_IDS))
        .securityKeys(cleanInMemory(), k -> k.configurationKeys(NO_KEYS))
        .install().warnings();
    assertEquals(Optional.empty(), severity(silent, SecurityKeyDiagnosticCodes.REQUIRING_ROLE_IMPLIED),
        "nothing to enumerate and nothing listed");

    JCustosServiceResolver.resetAll();
    List<JCustosBootstrapWarning> listed = new TestBootstrap()
        .roles(r -> r.hierarchy(opaque))
        .sessions(s -> s.securityVersion(new InMemoryJCustosVersionStore()).subjectIdResolver(SUBJECT_IDS))
        .securityKeys(cleanInMemory(), k -> k.configurationKeys(NO_KEYS).knownRoles(List.of(superuser)))
        .install().warnings();
    assertTrue(warning(listed, SecurityKeyDiagnosticCodes.REQUIRING_ROLE_IMPLIED).orElseThrow()
        .message().contains("'superuser' implies 'admin'"));
  }

  @Test
  @DisplayName("open point 16: a requiring role without a notification sender is a hint (INFO in every mode); a sender or no requiring role silences it")
  void notificationSenderHint() {
    for (JCustosBootstrapMode mode : JCustosBootstrapMode.values()) {
      assertEquals(Optional.of(Severity.INFO), severity(installCollecting(mode, bundle(RP_ID,
              Set.of(ORIGIN), adminHardwarePolicy(), new InMemoryWebAuthnCredentialStore(),
              new InMemorySecurityKeyAccountStateStore(), new InMemoryRoleAssignmentStore(),
              gatedPaths()).build()),
          SecurityKeyDiagnosticCodes.REQUIRING_ROLE_WITHOUT_NOTIFICATION_SENDER), mode.name());
    }
    assertEquals(Optional.empty(), severity(installCollecting(JCustosBootstrapMode.STRICT,
            SecurityKeyFixtures.clean(new InMemoryWebAuthnCredentialStore(),
                new InMemorySecurityKeyAccountStateStore(), new InMemoryRoleAssignmentStore()).build()),
        SecurityKeyDiagnosticCodes.REQUIRING_ROLE_WITHOUT_NOTIFICATION_SENDER));
    assertEquals(Optional.empty(), severity(installCollecting(JCustosBootstrapMode.STRICT,
            bundle(RP_ID, Set.of(ORIGIN), SecurityKeyPolicy.of(List.of(RoleSecurityKeyRule.optional(ADMIN))),
                new InMemoryWebAuthnCredentialStore(), new InMemorySecurityKeyAccountStateStore(),
                new InMemoryRoleAssignmentStore(), gatedPaths()).build()),
        SecurityKeyDiagnosticCodes.REQUIRING_ROLE_WITHOUT_NOTIFICATION_SENDER));
  }

  @Test
  @DisplayName("configuration keys: a different RP ID, origin set or period is webauthn/config-keys-ignored - ERROR in STRICT (inert configuration, JS-SEC-055); the keys are named, the values not")
  void configurationKeysIgnored() {
    Map<String, String> props = Map.of(
        WebAuthnConfigurationKeys.RP_ID_PROPERTY, "secret-host.example",
        WebAuthnConfigurationKeys.STEP_UP_MAX_AGE_PROPERTY, "PT2M");
    Map<String, String> env = Map.of(WebAuthnConfigurationKeys.ORIGINS_ENV,
        "https://app.example, https://www.app.example");
    List<JCustosBootstrapWarning> warnings = installCollecting(JCustosBootstrapMode.STRICT,
        cleanInMemory(), new WebAuthnConfigurationKeys(props::get, env::get));

    JCustosBootstrapWarning finding =
        warning(warnings, SecurityKeyDiagnosticCodes.CONFIG_KEYS_IGNORED).orElseThrow();
    assertEquals(Severity.ERROR, finding.severity());
    assertTrue(errorCodes(warnings).contains(SecurityKeyDiagnosticCodes.CONFIG_KEYS_IGNORED),
        "STRICT refuses to start on the ignored keys");
    assertTrue(finding.message().contains(WebAuthnConfigurationKeys.RP_ID_PROPERTY), finding.message());
    assertTrue(finding.message().contains(WebAuthnConfigurationKeys.ORIGINS_ENV), finding.message());
    assertTrue(finding.message().contains(WebAuthnConfigurationKeys.STEP_UP_MAX_AGE_PROPERTY),
        finding.message());
    assertFalse(finding.message().contains("secret-host"), finding.message());

    for (JCustosBootstrapMode mode : List.of(JCustosBootstrapMode.PRODUCTION,
        JCustosBootstrapMode.DEVELOPMENT)) {
      assertEquals(Optional.of(Severity.WARNING), severity(installCollecting(mode, cleanInMemory(),
          new WebAuthnConfigurationKeys(props::get, env::get)),
          SecurityKeyDiagnosticCodes.CONFIG_KEYS_IGNORED), mode.name());
    }
  }

  @Test
  @DisplayName("a step-up age tightened through the configuration key but not applied to the bundle refuses STRICT")
  void tightenedStepUpNotAppliedRefusesStrict() {
    Map<String, String> props = Map.of(WebAuthnConfigurationKeys.STEP_UP_MAX_AGE_PROPERTY, "PT1M");
    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> new TestBootstrap()
            .mode(JCustosBootstrapMode.STRICT)
            .sessions(s -> s.securityVersion(new InMemoryJCustosVersionStore()).subjectIdResolver(SUBJECT_IDS))
            .securityKeys(SecurityKeyFixtures.clean(new InMemoryWebAuthnCredentialStore(),
                    new InMemorySecurityKeyAccountStateStore(), new InMemoryRoleAssignmentStore())
                    .build(),
                k -> k.configurationKeys(new WebAuthnConfigurationKeys(props::get, name -> null))
                    .currentAssurance(Optional::empty))
            .install());
    assertTrue(errorCodes(refused.warnings()).contains(SecurityKeyDiagnosticCodes.CONFIG_KEYS_IGNORED),
        refused.warnings().toString());
  }

  @Test
  @DisplayName("configuration keys that match the bundle are no finding (origin compared in canonical form)")
  void configurationKeysMatching() {
    Map<String, String> props = Map.of(
        WebAuthnConfigurationKeys.RP_ID_PROPERTY, "APP.example",
        WebAuthnConfigurationKeys.ORIGINS_PROPERTY, "https://app.example:443/",
        WebAuthnConfigurationKeys.STEP_UP_MAX_AGE_PROPERTY, "PT5M");
    List<JCustosBootstrapWarning> warnings = installCollecting(JCustosBootstrapMode.STRICT,
        cleanInMemory(), new WebAuthnConfigurationKeys(props::get, name -> null));
    assertEquals(Optional.empty(), severity(warnings, SecurityKeyDiagnosticCodes.CONFIG_KEYS_IGNORED));
    assertEquals(Optional.empty(), severity(warnings, SecurityKeyDiagnosticCodes.CONFIG_KEY_INVALID));
  }

  @Test
  @DisplayName("an unreadable configuration key is webauthn/config-key-invalid: ERROR in STRICT, WARNING otherwise")
  void configurationKeyInvalid() {
    Map<String, String> props = Map.of(WebAuthnConfigurationKeys.RECOVERY_CODE_COUNT_PROPERTY, "lots");
    WebAuthnConfigurationKeys keys = new WebAuthnConfigurationKeys(props::get, name -> null);
    assertEquals(Optional.of(Severity.ERROR), severity(
        installCollecting(JCustosBootstrapMode.STRICT, cleanInMemory(), keys),
        SecurityKeyDiagnosticCodes.CONFIG_KEY_INVALID));
    assertEquals(Optional.of(Severity.WARNING), severity(
        installCollecting(JCustosBootstrapMode.PRODUCTION, cleanInMemory(), keys),
        SecurityKeyDiagnosticCodes.CONFIG_KEY_INVALID));
  }

  // ---------------------------------------------------------------------------------------
  // wiring

  @Test
  @DisplayName("S5c wired: a role grant through the registered store raises the version and starts the enrolment period")
  void roleGrantRaisesVersionAndStartsPeriod() {
    JCustosVersionStore versions = new InMemoryJCustosVersionStore();
    InMemoryRoleAssignmentStore plain = new InMemoryRoleAssignmentStore();
    InMemorySecurityKeyAccountStateStore accounts = new InMemorySecurityKeyAccountStateStore();
    Instant now = Instant.parse("2026-12-14T10:00:00Z");
    new TestBootstrap()
        .sessions(s -> s.securityVersion(versions).subjectIdResolver(SUBJECT_IDS))
        .securityKeys(bundle(RP_ID, Set.of(ORIGIN), adminHardwarePolicy(),
                new InMemoryWebAuthnCredentialStore(), accounts, plain, gatedPaths()).build(),
            k -> k.configurationKeys(NO_KEYS).clock(Clock.fixed(now, ZoneOffset.UTC)))
        .install();

    SubjectId alice = SubjectId.of("alice");
    JCustosVersionKey key = new JCustosVersionKey(TenantId.DEFAULT, alice);
    long before = versions.current(key).value();
    RoleAssignmentStore wired = WebAuthnServices.registered().orElseThrow().roleStore();
    assertTrue(wired.assignRole(new RoleAssignmentKey(TenantId.DEFAULT, alice), ADMIN));

    assertTrue(versions.current(key).value() > before, "the role grant raised the version");
    assertTrue(plain.findRoles(new RoleAssignmentKey(TenantId.DEFAULT, alice)).contains(ADMIN));
    SecurityKeyAccountState state = accounts.find(TenantId.DEFAULT, alice, RP_ID).orElseThrow();
    assertEquals(Optional.of(now.plus(SecurityKeyPolicy.DEFAULT_ENROLMENT_GRACE_PERIOD)),
        state.enrolmentDeadline());
  }

  @Test
  @DisplayName("RF04: the requirement tracker audits through the service registered after the bootstrap, not one captured at bootstrap")
  void trackerResolvesTheAuditServicePerRecord() {
    JCustosVersionStore versions = new InMemoryJCustosVersionStore();
    Instant now = Instant.parse("2026-12-14T10:00:00Z");
    StoreBackedJCustosAuditService atBootstrap =
        new StoreBackedJCustosAuditService(new InMemoryAuditEventStore());
    JCustosServiceResolver.setJCustosAuditService(atBootstrap);
    new TestBootstrap()
        .sessions(s -> s.securityVersion(versions).subjectIdResolver(SUBJECT_IDS))
        .securityKeys(bundle(RP_ID, Set.of(ORIGIN), adminHardwarePolicy(),
                new InMemoryWebAuthnCredentialStore(), new InMemorySecurityKeyAccountStateStore(),
                new InMemoryRoleAssignmentStore(), gatedPaths()).build(),
            k -> k.configurationKeys(NO_KEYS).clock(Clock.fixed(now, ZoneOffset.UTC)))
        .install();
    // A decorator registered after the bootstrap, as MultiFactorAuditBusBridge.install(...) does.
    StoreBackedJCustosAuditService registeredLater =
        new StoreBackedJCustosAuditService(new InMemoryAuditEventStore());
    JCustosServiceResolver.setJCustosAuditService(registeredLater);

    RoleAssignmentStore wired = WebAuthnServices.registered().orElseThrow().roleStore();
    assertTrue(wired.assignRole(new RoleAssignmentKey(TenantId.DEFAULT, SubjectId.of("alice")),
        ADMIN));

    List<AuditEvent> recorded = registeredLater.query(AuditQuery.all());
    assertTrue(recorded.stream().anyMatch(SecurityKeyRequirementAdded.class::isInstance),
        "the requirement record reaches the service registered later: " + recorded);
    assertTrue(atBootstrap.query(AuditQuery.all()).stream()
        .noneMatch(SecurityKeyRequirementAdded.class::isInstance),
        "nothing goes to the service captured at bootstrap");
  }

  @Test
  @DisplayName("without a version store the role store stays undecorated: webauthn/no-version-store (ERROR in STRICT)")
  void noVersionStore() {
    InMemoryRoleAssignmentStore plain = new InMemoryRoleAssignmentStore();
    List<JCustosBootstrapWarning> warnings = new ArrayList<>();
    try {
      warnings.addAll(new TestBootstrap()
          .mode(JCustosBootstrapMode.STRICT)
          .securityKeys(bundle(RP_ID, Set.of(ORIGIN), adminHardwarePolicy(),
                  new InMemoryWebAuthnCredentialStore(), new InMemorySecurityKeyAccountStateStore(),
                  plain, gatedPaths()).build(),
              k -> k.configurationKeys(NO_KEYS).currentAssurance(Optional::empty))
          .install().warnings());
    } catch (JCustosBootstrapException refused) {
      warnings.addAll(refused.warnings());
    }
    assertEquals(Optional.of(Severity.ERROR), severity(warnings, SecurityKeyDiagnosticCodes.NO_VERSION_STORE));
    assertSame(plain, WebAuthnServices.registered().orElseThrow().roleStore());
  }

  @Test
  @DisplayName("an already decorated role store is kept and receives the tracker")
  void decoratedStoreKept() {
    JCustosVersionStore versions = new InMemoryJCustosVersionStore();
    VersionBumpingRoleAssignmentStore decorated =
        new VersionBumpingRoleAssignmentStore(new InMemoryRoleAssignmentStore(), versions);
    InMemorySecurityKeyAccountStateStore accounts = new InMemorySecurityKeyAccountStateStore();
    new TestBootstrap()
        .securityKeys(bundle(RP_ID, Set.of(ORIGIN), adminHardwarePolicy(),
                new InMemoryWebAuthnCredentialStore(), accounts, decorated, gatedPaths()).build(),
            k -> k.configurationKeys(NO_KEYS))
        .install();

    assertSame(decorated, WebAuthnServices.registered().orElseThrow().roleStore());
    decorated.assignRole(new RoleAssignmentKey(TenantId.DEFAULT, SubjectId.of("bob")), ADMIN);
    assertTrue(accounts.find(TenantId.DEFAULT, SubjectId.of("bob"), RP_ID).isPresent(),
        "the tracker recorded the requirement");
  }

  @Test
  @DisplayName("the authorization service is wrapped: admin withheld without proof, user kept")
  void authorizationWrapped() {
    InMemoryRoleAssignmentStore roles = new InMemoryRoleAssignmentStore();
    RoleAssignmentKey alice = new RoleAssignmentKey(TenantId.DEFAULT, SubjectId.of("alice"));
    roles.assignRole(alice, ADMIN);
    roles.assignRole(alice, USER);
    JCustosServiceResolver.<String>setSubjectIdResolver(SubjectId::of);
    StoreBackedRoleAuthorizationService<String> authorization =
        new StoreBackedRoleAuthorizationService<>(roles, SubjectId::of);

    JCustosRuntime runtime = new TestBootstrap()
        .authorization(authorization)
        .sessions(s -> s.securityVersion(new InMemoryJCustosVersionStore()).subjectIdResolver(SUBJECT_IDS))
        .securityKeys(bundle(RP_ID, Set.of(ORIGIN), adminHardwarePolicy(),
                new InMemoryWebAuthnCredentialStore(), new InMemorySecurityKeyAccountStateStore(),
                roles, gatedPaths()).build(),
            k -> k.configurationKeys(NO_KEYS).currentAssurance(Optional::empty))
        .install();

    AuthorizationService<String> wrapped = JCustosServiceResolver.authorizationService();
    assertInstanceOf(WithholdingAuthorizationService.class, wrapped);
    assertEquals(Set.of(USER), Set.copyOf(wrapped.rolesFor("alice").roleNames()));
    assertTrue(hasService(runtime, AuthorizationService.class, "bootstrap-security-keys"));
  }

  @Test
  @DisplayName("positive path: with a key proof in the session and two attested keys, the wired supplier and store release admin")
  void authorizationReleasedWithProof() {
    Instant now = Instant.parse("2026-12-14T10:00:00Z");
    InMemoryRoleAssignmentStore roles = new InMemoryRoleAssignmentStore();
    InMemoryWebAuthnCredentialStore keys = new InMemoryWebAuthnCredentialStore();
    InMemorySecurityKeyAccountStateStore accounts = new InMemorySecurityKeyAccountStateStore();
    JCustosServiceResolver.<String>setSubjectIdResolver(SubjectId::of);
    AtomicReference<AuthenticationAssurance> session = new AtomicReference<>();
    new TestBootstrap()
        .authorization(new StoreBackedRoleAuthorizationService<>(roles, SubjectId::of))
        .sessions(s -> s.securityVersion(new InMemoryJCustosVersionStore()).subjectIdResolver(SUBJECT_IDS))
        .securityKeys(bundle(RP_ID, Set.of(ORIGIN), adminHardwarePolicy(), keys, accounts, roles,
                gatedPaths()).build(),
            k -> k.configurationKeys(NO_KEYS).clock(Clock.fixed(now, ZoneOffset.UTC))
                .currentAssurance(() -> Optional.ofNullable(session.get())))
        .install();

    SubjectId alice = SubjectId.of("alice");
    RoleAssignmentKey aliceRoles = new RoleAssignmentKey(TenantId.DEFAULT, alice);
    RoleAssignmentStore wired = WebAuthnServices.registered().orElseThrow().roleStore();
    wired.assignRole(aliceRoles, USER);
    wired.assignRole(aliceRoles, ADMIN);
    AuthorizationService<String> authorization = JCustosServiceResolver.authorizationService();
    SessionId sessionId = new SessionId("session-alice-1");

    session.set(AuthenticationAssurance.first(sessionId, TenantId.DEFAULT, alice,
        AuthenticationProof.password(now), now));
    assertEquals(Set.of(USER), rolesOf(authorization, "alice"), "password only, no keys");

    UserHandle handle = accounts.find(TenantId.DEFAULT, alice, RP_ID).orElseThrow().userHandle();
    keys.add(SecurityKeyFixtures.nitrokey(alice, handle, 1, now)).getOrThrow();
    keys.add(SecurityKeyFixtures.nitrokey(alice, handle, 2, now)).getOrThrow();
    assertEquals(Set.of(USER), rolesOf(authorization, "alice"), "two keys, but no key proof");

    session.set(session.get().withProof(AuthenticationProof.deviceBoundKey(now, true), now));
    assertEquals(Set.of(ADMIN, USER), rolesOf(authorization, "alice"),
        "the assurance of the configured supplier releases admin");

    // the resolver is looked up at each call; a tenant of null withholds, never the default tenant
    JCustosServiceResolver.setSubjectIdResolver(new SubjectIdResolver<String>() {
      @Override
      public SubjectId resolve(String subject) {
        return SubjectId.of(subject);
      }

      @Override
      public TenantId tenantFor(String subject) {
        return null;
      }
    });
    assertEquals(Set.of(USER), rolesOf(authorization, "alice"),
        "a resolver that answers no tenant withholds the requiring role");
  }

  @Test
  @DisplayName("a policy without a requiring role leaves the authorization service as it is")
  void optionalPolicyLeavesAuthorization() {
    InMemoryRoleAssignmentStore roles = new InMemoryRoleAssignmentStore();
    StoreBackedRoleAuthorizationService<String> authorization =
        new StoreBackedRoleAuthorizationService<>(roles, SubjectId::of);
    JCustosRuntime runtime = new TestBootstrap()
        .authorization(authorization)
        .sessions(s -> s.securityVersion(new InMemoryJCustosVersionStore()).subjectIdResolver(SUBJECT_IDS))
        .securityKeys(bundle(RP_ID, Set.of(ORIGIN), SecurityKeyPolicy.of(List.of()),
                new InMemoryWebAuthnCredentialStore(), new InMemorySecurityKeyAccountStateStore(),
                roles, gatedPaths()).build(),
            k -> k.configurationKeys(NO_KEYS))
        .install();

    assertFalse(hasService(runtime, AuthorizationService.class, "bootstrap-security-keys"),
        runtime.services().toString());
    assertFalse(JCustosServiceResolver.findAuthorizationService()
        .filter(WithholdingAuthorizationService.class::isInstance).isPresent());
    assertEquals(Optional.empty(),
        severity(runtime.warnings(), SecurityKeyDiagnosticCodes.WITHHOLDING_WITHOUT_ASSURANCE));
  }

  @Test
  @DisplayName("without a source of the session assurance: webauthn/withholding-without-assurance (WARNING), requiring roles withheld")
  void withholdingWithoutAssurance() {
    InMemoryRoleAssignmentStore roles = new InMemoryRoleAssignmentStore();
    StoreBackedRoleAuthorizationService<String> authorization =
        new StoreBackedRoleAuthorizationService<>(roles, SubjectId::of);
    List<JCustosBootstrapWarning> warnings = new TestBootstrap()
        .mode(JCustosBootstrapMode.STRICT)
        .authorization(authorization)
        .sessions(s -> s.securityVersion(new InMemoryJCustosVersionStore()).subjectIdResolver(SUBJECT_IDS))
        .securityKeys(bundle(RP_ID, Set.of(ORIGIN), adminHardwarePolicy(),
                new InMemoryWebAuthnCredentialStore(), new InMemorySecurityKeyAccountStateStore(),
                roles, gatedPaths()).build(),
            k -> k.configurationKeys(NO_KEYS))
        .installCollecting();
    assertEquals(Optional.of(Severity.WARNING),
        severity(warnings, SecurityKeyDiagnosticCodes.WITHHOLDING_WITHOUT_ASSURANCE));
  }

  @Test
  @DisplayName("WebAuthnDiagnosticContributor reports the findings of the registered bundle; silent without one")
  void contributor() {
    assertEquals(List.of(), contribute());

    new TestBootstrap()
        .sessions(s -> s.securityVersion(new InMemoryJCustosVersionStore()).subjectIdResolver(SUBJECT_IDS))
        .securityKeys(bundle(RP_ID, Set.of(ORIGIN), adminHardwarePolicy(),
                new InMemoryWebAuthnCredentialStore(), new InMemorySecurityKeyAccountStateStore(),
                new InMemoryRoleAssignmentStore(),
                SignInPathPolicies.of(new InMemoryLoginAttemptPolicy())).build(),
            k -> k.configurationKeys(NO_KEYS))
        .install();

    List<String> codes = contribute().stream().map(ServiceWarning::code).toList();
    assertTrue(codes.contains(SecurityKeyDiagnosticCodes.SIGN_IN_GATE_ALLOW_ALL), codes.toString());
    assertTrue(codes.contains(SecurityKeyDiagnosticCodes.IN_MEMORY_STORE), codes.toString());
  }

  @Test
  @DisplayName("WebAuthnDiagnosticContributor judges with the configuration keys and known roles of the bootstrap")
  void contributorUsesBootstrapInputs() {
    RoleName superuser = new RoleName("superuser");
    RoleHierarchy opaque = held -> superuser.equals(held) ? Set.of(held, ADMIN) : Set.of(held);
    Map<String, String> props = Map.of(WebAuthnConfigurationKeys.RP_ID_PROPERTY, "other.example");
    List<JCustosBootstrapWarning> installed = new TestBootstrap()
        .roles(r -> r.hierarchy(opaque))
        .sessions(s -> s.securityVersion(new InMemoryJCustosVersionStore()).subjectIdResolver(SUBJECT_IDS))
        .securityKeys(cleanInMemory(), k -> k.knownRoles(List.of(superuser))
            .configurationKeys(new WebAuthnConfigurationKeys(props::get, name -> null)))
        .install().warnings();
    assertTrue(severity(installed, SecurityKeyDiagnosticCodes.CONFIG_KEYS_IGNORED).isPresent());
    assertTrue(severity(installed, SecurityKeyDiagnosticCodes.REQUIRING_ROLE_IMPLIED).isPresent());

    List<String> codes = contribute().stream().map(ServiceWarning::code).toList();
    assertTrue(codes.contains(SecurityKeyDiagnosticCodes.CONFIG_KEYS_IGNORED), codes.toString());
    assertTrue(codes.contains(SecurityKeyDiagnosticCodes.REQUIRING_ROLE_IMPLIED), codes.toString());

    // a bundle registered by other means is judged with the defaults
    WebAuthnServices.register(cleanInMemory());
    List<String> defaults = contribute().stream().map(ServiceWarning::code).toList();
    assertFalse(defaults.contains(SecurityKeyDiagnosticCodes.REQUIRING_ROLE_IMPLIED), defaults.toString());
  }

  @Test
  @DisplayName("WebAuthnDiagnosticContributor: an authorization service replaced after install() is webauthn/withholding-not-in-effect")
  void contributorWithholdingNotInEffect() {
    InMemoryRoleAssignmentStore roles = new InMemoryRoleAssignmentStore();
    new TestBootstrap()
        .authorization(new StoreBackedRoleAuthorizationService<>(roles, SubjectId::of))
        .sessions(s -> s.securityVersion(new InMemoryJCustosVersionStore()).subjectIdResolver(SUBJECT_IDS))
        .securityKeys(SecurityKeyFixtures.clean(new InMemoryWebAuthnCredentialStore(),
                new InMemorySecurityKeyAccountStateStore(), roles).build(),
            k -> k.configurationKeys(NO_KEYS).currentAssurance(Optional::empty))
        .install();
    assertFalse(contribute().stream().map(ServiceWarning::code).toList()
        .contains(SecurityKeyDiagnosticCodes.WITHHOLDING_NOT_IN_EFFECT));

    JCustosServiceResolver.setAuthorizationService(
        new StoreBackedRoleAuthorizationService<String>(roles, SubjectId::of));

    List<String> codes = contribute().stream().map(ServiceWarning::code).toList();
    assertTrue(codes.contains(SecurityKeyDiagnosticCodes.WITHHOLDING_NOT_IN_EFFECT), codes.toString());
  }

  @Test
  @DisplayName("JCustosServiceResolver.resetAll() forgets the registered bundle")
  void resetForgetsBundle() {
    new TestBootstrap()
        .securityKeys(cleanInMemory(), k -> k.configurationKeys(NO_KEYS))
        .install();
    assertTrue(WebAuthnServices.registered().isPresent());
    JCustosServiceResolver.resetAll();
    assertTrue(WebAuthnServices.registered().isEmpty());
  }

  // ---------------------------------------------------------------------------------------
  // helpers

  private static WebAuthnServices cleanInMemory() {
    return bundle(RP_ID, Set.of(ORIGIN), adminHardwarePolicy(),
        new InMemoryWebAuthnCredentialStore(), new InMemorySecurityKeyAccountStateStore(),
        new InMemoryRoleAssignmentStore(), gatedPaths()).build();
  }

  private static Set<RoleName> rolesOf(AuthorizationService<String> authorization, String user) {
    return Set.copyOf(authorization.rolesFor(user).roleNames());
  }

  private static TestBootstrap strict(EclipseStoreJCustosStorage storage) {
    return new TestBootstrap()
        .mode(JCustosBootstrapMode.STRICT)
        .sessions(s -> s.securityVersion(storage.securityVersionStore()).subjectIdResolver(SUBJECT_IDS));
  }

  private static List<JCustosBootstrapWarning> installCollecting(JCustosBootstrapMode mode,
                                                                 WebAuthnServices services) {
    return installCollecting(mode, services, NO_KEYS);
  }

  private static List<JCustosBootstrapWarning> installCollecting(JCustosBootstrapMode mode,
                                                                 WebAuthnServices services,
                                                                 WebAuthnConfigurationKeys keys) {
    JCustosServiceResolver.resetAll();
    return new TestBootstrap()
        .mode(mode)
        .sessions(s -> s.securityVersion(new InMemoryJCustosVersionStore()).subjectIdResolver(SUBJECT_IDS))
        .securityKeys(services, k -> k.configurationKeys(keys).currentAssurance(Optional::empty))
        .installCollecting();
  }

  private static List<String> webauthnFindings(List<JCustosBootstrapWarning> warnings) {
    return warnings.stream().map(JCustosBootstrapWarning::code)
        .filter(code -> code.startsWith("webauthn/") || code.startsWith("totp/")).toList();
  }

  private static List<String> errorCodes(List<JCustosBootstrapWarning> warnings) {
    return warnings.stream().filter(w -> w.severity() == Severity.ERROR)
        .map(JCustosBootstrapWarning::code).toList();
  }

  private static Optional<Severity> severity(List<JCustosBootstrapWarning> warnings, String code) {
    return warning(warnings, code).map(JCustosBootstrapWarning::severity);
  }

  private static Optional<JCustosBootstrapWarning> warning(List<JCustosBootstrapWarning> warnings,
                                                           String code) {
    return warnings.stream().filter(w -> code.equals(w.code())).findFirst();
  }

  private static boolean hasService(JCustosRuntime runtime, Class<?> spi, String source) {
    return runtime.services().stream()
        .anyMatch(s -> spi.equals(s.spi()) && source.equals(s.source()));
  }

  private static List<ServiceWarning> contribute() {
    List<ServiceWarning> warnings = new ArrayList<>();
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
        warnings.add(warning);
        return this;
      }
    });
    return warnings;
  }

  /** The common configuration steps the adapters run, then the STRICT gate. */
  private static final class TestBootstrap extends AbstractJCustosBootstrap<TestBootstrap> {

    @Override
    public JCustosRuntime install() {
      List<RegisteredJCustosService> services = new ArrayList<>();
      List<JCustosBootstrapWarning> warnings = new ArrayList<>();
      applyAuditConfiguration(services, warnings);
      warnings.removeIf(w -> "audit/noop-fallback".equals(w.code()));
      applySessionConfiguration(AdapterKind.REST, services, warnings);
      applyRoleConfiguration(services, warnings);
      applySecurityKeyConfiguration(services, warnings);
      if (state.mode() == JCustosBootstrapMode.STRICT
          && warnings.stream().anyMatch(w -> w.severity() == Severity.ERROR)) {
        throw new JCustosBootstrapException(warnings);
      }
      return new JCustosRuntime(services, warnings, state.mode());
    }

    /** Installs and answers the findings, also when STRICT refuses. */
    List<JCustosBootstrapWarning> installCollecting() {
      try {
        return install().warnings();
      } catch (JCustosBootstrapException refused) {
        return refused.warnings();
      }
    }
  }
}
