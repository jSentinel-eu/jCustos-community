/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 */
package eu.jsentinel.jcustos.credential.webauthn;

import eu.jsentinel.jcustos.accountlifecycle.JCustosNotificationSender;
import eu.jsentinel.jcustos.accountlifecycle.LoggingNotificationSender;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.totp.InMemoryTotpCredentialStore;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.roles.InMemoryRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.webauthn.policy.EffectiveSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemorySecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemoryWebAuthnCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("WebAuthnServices - the security-key bundle of the DX bootstrap (S9)")
class WebAuthnServicesTest {

  private final SecurityKeyPolicyEvaluator evaluator =
      SecurityKeyPolicyEvaluator.of(SecurityKeyPolicy.of(List.of()));
  private final InMemoryWebAuthnCredentialStore keys = new InMemoryWebAuthnCredentialStore();
  private final InMemorySecurityKeyAccountStateStore accounts =
      new InMemorySecurityKeyAccountStateStore();
  private final InMemoryRoleAssignmentStore roles = new InMemoryRoleAssignmentStore();
  private final SignInPathPolicies paths = SignInPathPolicies.of(new InMemoryLoginAttemptPolicy());

  @BeforeEach
  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
  }

  private WebAuthnServices.Builder complete() {
    return WebAuthnServices.builder("app.example", Set.of("https://app.example"))
        .evaluator(evaluator)
        .ceremonies(refusing())
        .credentials(keys)
        .accountStates(accounts)
        .roleStore(roles)
        .signInPaths(paths);
  }

  @Test
  @DisplayName("a complete builder carries every part; optional parts are empty")
  void completeBundle() {
    WebAuthnServices services = complete().attestationTrustAnchorCount(2).build();

    assertEquals("app.example", services.rpId());
    assertEquals(Set.of("https://app.example"), services.origins());
    assertEquals(2, services.attestationTrustAnchorCount());
    assertSame(evaluator, services.evaluator());
    assertSame(evaluator.policy(), services.policy());
    assertSame(keys, services.credentials());
    assertSame(accounts, services.accountStates());
    assertSame(roles, services.roleStore());
    assertSame(paths, services.signInPaths());
    assertEquals(Optional.empty(), services.assurances());
    assertEquals(Optional.empty(), services.totpCredentials());
    assertEquals(Optional.empty(), services.metadataNextUpdate());
    assertEquals(Optional.empty(), services.notificationSender());
  }

  @Test
  @DisplayName("every required part is checked by build()")
  void requiredParts() {
    assertThrows(IllegalStateException.class, () -> WebAuthnServices
        .builder("app.example", Set.of("https://app.example")).build());
    assertThrows(IllegalStateException.class, () -> WebAuthnServices
        .builder("app.example", Set.of("https://app.example"))
        .evaluator(evaluator).ceremonies(refusing()).credentials(keys).accountStates(accounts)
        .roleStore(roles).build());
    assertThrows(IllegalArgumentException.class,
        () -> WebAuthnServices.builder(" ", Set.of("https://app.example")));
    assertThrows(IllegalArgumentException.class,
        () -> WebAuthnServices.builder("app.example", Set.of()));
    assertThrows(IllegalArgumentException.class, () -> complete().attestationTrustAnchorCount(-1));
    assertThrows(NullPointerException.class, () -> complete().notificationSender(null));
  }

  @Test
  @DisplayName("withRoleStore / withAssurances copy everything else")
  void copies() {
    InMemoryTotpCredentialStore totp = new InMemoryTotpCredentialStore();
    Instant next = Instant.parse("2027-01-01T00:00:00Z");
    JCustosNotificationSender sender = new LoggingNotificationSender();
    WebAuthnServices original = complete().totpCredentials(totp).metadataNextUpdate(next)
        .notificationSender(sender).attestationTrustAnchorCount(3).build();
    InMemoryRoleAssignmentStore otherRoles = new InMemoryRoleAssignmentStore();
    InMemoryAuthenticationAssuranceStore assurances = new InMemoryAuthenticationAssuranceStore();

    WebAuthnServices copy = original.withRoleStore(otherRoles).withAssurances(assurances);

    assertNotSame(original, copy);
    assertSame(otherRoles, copy.roleStore());
    assertSame(roles, original.roleStore());
    assertEquals(Optional.of(assurances), copy.assurances());
    assertEquals(Optional.of(totp), copy.totpCredentials());
    assertEquals(Optional.of(next), copy.metadataNextUpdate());
    assertEquals(Optional.of(sender), copy.notificationSender());
    assertEquals(3, copy.attestationTrustAnchorCount());
    assertSame(original.ceremonies(), copy.ceremonies());
  }

  @Test
  @DisplayName("inventory() counts the keys of the RP ID and, with a TOTP store, TOTP")
  void inventory() {
    EffectiveSecurityKeyRule rule = evaluator.effectiveRule(Set.of()).getOrThrow();
    assertEquals(0, complete().build().inventory()
        .inventoryOf(TenantId.DEFAULT, SubjectId.of("alice"), rule).compliantActiveKeys());
    assertEquals(false, complete().totpCredentials(new InMemoryTotpCredentialStore()).build()
        .inventory().inventoryOf(TenantId.DEFAULT, SubjectId.of("alice"), rule).totpActive());
  }

  @Test
  @DisplayName("register / registered / clearRegistration, and JCustosServiceResolver.resetAll() clears")
  void registration() {
    assertEquals(Optional.empty(), WebAuthnServices.registered());
    WebAuthnServices services = complete().build();
    WebAuthnServices.register(services);
    assertEquals(Optional.of(services), WebAuthnServices.registered());
    WebAuthnServices.clearRegistration();
    assertEquals(Optional.empty(), WebAuthnServices.registered());

    WebAuthnServices.register(services);
    JCustosServiceResolver.resetAll();
    assertEquals(Optional.empty(), WebAuthnServices.registered());
    assertThrows(NullPointerException.class, () -> WebAuthnServices.register(null));
  }

  @Test
  @DisplayName("toString names no store contents")
  void toStringIsMetadataOnly() {
    String text = complete().build().toString();
    assertTrue(text.contains("rpId=app.example"), text);
    assertTrue(text.contains("rules=0"), text);
  }

  private static WebAuthnCeremonyService refusing() {
    return (WebAuthnCeremonyService) Proxy.newProxyInstance(
        WebAuthnServicesTest.class.getClassLoader(),
        new Class<?>[] {WebAuthnCeremonyService.class},
        (proxy, method, args) -> switch (method.getName()) {
          case "toString" -> "Refusing";
          case "hashCode" -> System.identityHashCode(proxy);
          case "equals" -> proxy == args[0];
          default -> throw new UnsupportedOperationException(method.getName());
        });
  }
}
