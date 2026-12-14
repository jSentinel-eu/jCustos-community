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

import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.accountlifecycle.LoggingNotificationSender;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.roles.StoreBackedRoleAuthorizationService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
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
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnConfigurationKeys;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnServices;
import eu.jsentinel.jcustos.credential.webauthn.policy.RoleSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.requirement.WithholdingAuthorizationService;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.vaadin.routes.SecureRouteDiscovery;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosStorage;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantLock;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The positive path of the role withholding through the Vaadin bootstrap (00.86.00, S9): with a
 * real {@code VaadinService} and {@code VaadinSession} (Browserless), the proofs recorded through
 * {@code VaadinAuthenticationAssurance} in the published store, read back through
 * {@code VaadinAuthenticationAssurance::current}, release the role with a requirement once the
 * account holds the keys of the rule. Would fail if the bootstrap wired another assurance source
 * or published another store than it registered. With a current service, the session-destroy
 * cleanup is installed and the INFO finding {@code webauthn/assurance-cleanup-not-installed}
 * stays away (the cleanup itself is tested in {@code jCustos-vaadin}). No mocks: Eclipse Store stores, the real bootstrap and authorization service.
 */
@DisplayName("VaadinSecurity.bootstrap().securityKeys(...) - a key proof in the Vaadin session releases the role (S9)")
class VaadinSecurityKeysWithholdingBrowserlessTest extends BrowserlessTest {

  private static final String RP_ID = "app.example";
  private static final RoleName ADMIN = new RoleName("admin");
  private static final RoleName USER = new RoleName("user");
  private static final UUID NITROKEY = UUID.fromString("ec99db19-cd1f-4c06-a2a9-940f17a6a30b");
  private static final SubjectId ALICE = SubjectId.of("alice");

  @TempDir
  Path storageDirectory;

  /** Strong reference: Vaadin's CurrentInstance holds the session weakly. */
  private VaadinSession session;
  private InMemorySubjectStore subjects;

  @BeforeEach
  void wire() {
    reset();
    session = VaadinSession.getCurrent();
    subjects = new InMemorySubjectStore();
  }

  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    VaadinAuthenticationAssurance.reset();
  }

  @Test
  @DisplayName("password only: admin withheld; two attested keys and a key proof in the Vaadin session: admin released")
  void keyProofReleasesAdmin() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDirectory)) {
      RoleAssignmentStore roleStore = storage.roleAssignmentStore();
      JCustosRuntime runtime = bootstrap(storage, roleStore);
      assertEquals(List.of(), securityKeyCodes(runtime.warnings()), runtime.warnings().toString());
      SubjectStores.setSubjectStore(subjects);
      JCustosServiceResolver.<String>setSubjectIdResolver(SubjectId::of);

      AuthorizationService<String> authorization = JCustosServiceResolver.authorizationService();
      assertInstanceOf(WithholdingAuthorizationService.class, authorization);
      AuthenticationAssuranceStore published = VaadinAuthenticationAssurance.store().orElseThrow();
      assertEquals(Optional.of(published), WebAuthnServices.registered().orElseThrow().assurances());

      RoleAssignmentStore wired = WebAuthnServices.registered().orElseThrow().roleStore();
      RoleAssignmentKey aliceRoles = new RoleAssignmentKey(TenantId.DEFAULT, ALICE);
      wired.assignRole(aliceRoles, USER);
      wired.assignRole(aliceRoles, ADMIN);
      subjects.setCurrentSubject("alice", String.class);

      // signed in with the password: the proof is in the published store, admin is withheld
      VaadinAuthenticationAssurance.recordProof(AuthenticationProof.password(Instant.now()))
          .getOrThrow();
      assertEquals(Set.of(USER), rolesOf(authorization));

      // two attested Nitrokeys and a key proof in this Vaadin session release admin
      Instant now = Instant.now();
      UserHandle handle = storage.securityKeyAccountStateStore()
          .find(TenantId.DEFAULT, ALICE, RP_ID).orElseThrow().userHandle();
      storage.webAuthnCredentialStore().add(nitrokey(handle, 1, now)).getOrThrow();
      storage.webAuthnCredentialStore().add(nitrokey(handle, 2, now)).getOrThrow();
      assertEquals(Set.of(USER), rolesOf(authorization), "the keys alone are no proof");
      VaadinAuthenticationAssurance.recordProof(AuthenticationProof.deviceBoundKey(now, true))
          .getOrThrow();
      assertEquals(Set.of(ADMIN, USER), rolesOf(authorization));
      SessionId key = VaadinAuthenticationAssurance.sessionIdOf(session).orElseThrow();
      assertTrue(published.find(key).isPresent(), "the proofs are in the published store");

      // another subject bound to this session does not inherit alice's proof
      subjects.setCurrentSubject("bob", String.class);
      assertEquals(Optional.empty(), VaadinAuthenticationAssurance.current());
    }
  }

  @Test
  @DisplayName("with a current VaadinService the bootstrap installs the session-destroy cleanup of the published store")
  void cleanupInstalledOnTheCurrentService() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDirectory)) {
      JCustosRuntime runtime = bootstrap(storage, storage.roleAssignmentStore());
      assertEquals(List.of(), securityKeyCodes(runtime.warnings()), runtime.warnings().toString());
      AuthenticationAssuranceStore published = VaadinAuthenticationAssurance.store().orElseThrow();
      Instant now = Instant.now();
      SessionId endingKey = SessionId.of(SessionRef.of("ending-session"));
      published.recordProof(endingKey, TenantId.DEFAULT, ALICE,
          AuthenticationProof.password(now), now).getOrThrow();

      // a second, real session of the same service that ends while the test's session lives on
      VaadinService service = session.getService();
      ReentrantLock lock = new ReentrantLock();
      VaadinSession ending = new VaadinSession(service) {
        @Override
        public Lock getLockInstance() {
          return lock;
        }
      };
      ending.lock();
      try {
        ending.setAttribute(VaadinAuthenticationAssurance.SESSION_ATTRIBUTE, endingKey.value());
      } finally {
        ending.unlock();
      }
      service.fireSessionDestroy(ending);

      assertEquals(Optional.empty(), published.find(endingKey),
          "the assurance does not outlive its session");
    }
  }

  // ---------------------------------------------------------------------------------------

  private JCustosRuntime bootstrap(EclipseStoreJCustosStorage storage, RoleAssignmentStore roles) {
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    SignInPathPolicies paths = SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy())
        .signInGate(new CredentialStatusSignInGate(new InMemoryCredentialStore()))
        .build();
    WebAuthnServices bundle = WebAuthnServices.builder(RP_ID, Set.of("https://app.example"))
        .attestationTrustAnchorCount(1)
        .evaluator(SecurityKeyPolicyEvaluator.of(SecurityKeyPolicy.of(
            List.of(RoleSecurityKeyRule.required(ADMIN, Set.of(NITROKEY))))))
        .ceremonies(refusingCeremonies())
        .credentials(storage.webAuthnCredentialStore())
        .accountStates(storage.securityKeyAccountStateStore())
        .roleStore(roles)
        .signInPaths(paths)
        .notificationSender(new LoggingNotificationSender())
        .build();
    return VaadinSecurity.bootstrap()
        .mode(JCustosBootstrapMode.STRICT)
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new StoreBackedRoleAuthorizationService<String>(roles, SubjectId::of))
        .audit(a -> a.logging())
        .logout(new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class))
        .denyByDefault(true)
        .discoverSecureRoutes(new NoRoutesDiscovery())
        .sessions(s -> s.subjectIdResolver((String subject) -> SubjectId.of(subject))
            .securityVersion(storage.securityVersionStore()))
        .securityKeys(bundle, k -> k.configurationKeys(
            new WebAuthnConfigurationKeys(name -> null, name -> null)))
        .install();
  }

  private static Set<RoleName> rolesOf(AuthorizationService<String> authorization) {
    return Set.copyOf(authorization.rolesFor("alice").roleNames());
  }

  private static WebAuthnCredentialRecord nitrokey(UserHandle handle, int number, Instant at) {
    byte[] id = ("credential-alice-" + number).getBytes(StandardCharsets.US_ASCII);
    byte[] publicKey = new byte[77];
    Arrays.fill(publicKey, (byte) number);
    return new WebAuthnCredentialRecord(TenantId.DEFAULT, ALICE, RP_ID, new CredentialId(id),
        handle, publicKey, 0, Optional.of(NITROKEY), Set.of(KeyTransport.USB), "packed",
        AttestationTrust.TRUSTED_ANCHOR, Optional.of(true), true, false, false, "key " + number,
        KeyStatus.ACTIVE, at, Optional.empty(), 0L);
  }

  private static WebAuthnCeremonyService refusingCeremonies() {
    return (WebAuthnCeremonyService) Proxy.newProxyInstance(
        VaadinSecurityKeysWithholdingBrowserlessTest.class.getClassLoader(),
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

  /** A discovery without findings - keeps the deny-by-default cross-check out of the picture. */
  private static final class NoRoutesDiscovery implements SecureRouteDiscovery {
    @Override
    public Stream<String> discoverPolicyNames() {
      return Stream.empty();
    }
  }
}
