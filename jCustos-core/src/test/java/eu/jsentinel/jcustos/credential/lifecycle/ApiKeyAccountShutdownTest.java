/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */
package eu.jsentinel.jcustos.credential.lifecycle;

import eu.jsentinel.jcustos.audit.ApiKeyDenied;
import eu.jsentinel.jcustos.authentication.ApiKeyAuthenticationService;
import eu.jsentinel.jcustos.authentication.ApiKeyRecord;
import eu.jsentinel.jcustos.authentication.ApiKeyStore;
import eu.jsentinel.jcustos.authentication.InMemoryApiKeyStore;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener;
import eu.jsentinel.jcustos.credential.change.RevokingListenerProbe;
import eu.jsentinel.jcustos.credential.emergency.EmergencyPolicyOverride;
import eu.jsentinel.jcustos.credential.emergency.MassCredentialStatusChange;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.CredentialStore;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC007 (CWE-613, CWE-285): an API key of an account that is disabled, locked or marked
 * compromised no longer authenticates - neither through the sign-in gate of
 * {@link ApiKeyAuthenticationService} nor after the status change revoked it through the API-key
 * step of {@link RevokingCredentialChangeListener}. Real {@link InMemoryCredentialStore} (of the
 * kit), {@link InMemoryApiKeyStore}, {@link Sha256TokenHasher} and a recording audit sink; the
 * failing stores are JDK dynamic proxies over the real ones. No mocks.
 */
@DisplayName("SC007 — account shutdown ends API-key access")
class ApiKeyAccountShutdownTest {

  private static final String ALICE = "alice";
  private static final SubjectId ALICE_ID = SubjectId.of(ALICE);
  private static final SubjectId BOB_ID = SubjectId.of("bob");
  private static final PermissionName ADMIN_ACCESS = new PermissionName("admin:access");

  private final CredentialTestKit kit = new CredentialTestKit();
  private final InMemoryApiKeyStore keys = new InMemoryApiKeyStore();
  private final Sha256TokenHasher hasher = new Sha256TokenHasher();
  private final ApiKeyAuthenticationService plain = new ApiKeyAuthenticationService(keys, hasher,
      kit.audit, TenantId.DEFAULT, kit.clock);

  ApiKeyAccountShutdownTest() {
    kit.register(ALICE, "alices password", CredentialStatus.ACTIVE);
    kit.register("bob", "bobs password", CredentialStatus.ACTIVE);
  }

  /** Stores an active key without expiry for {@code subject}; returns the plain key. */
  private String keyOf(SubjectId subject) {
    String plainKey = "key-of-" + subject.value() + "-0123456789abcdef";
    keys.save(new ApiKeyRecord(hasher.hash(plainKey.toCharArray()), TenantId.DEFAULT, subject,
        "ci " + subject.value(), Set.of(ADMIN_ACCESS), kit.clock.instant(), Optional.empty(),
        Optional.empty(), Optional.empty()));
    return plainKey;
  }

  private ApiKeyAuthenticationService gated(CredentialStore store) {
    return plain.withSignInGate(new CredentialStatusSignInGate(store, kit.lifecycle()));
  }

  private boolean allRevoked(SubjectId subject) {
    return keys.listBySubject(TenantId.DEFAULT, subject).stream()
        .allMatch(ApiKeyRecord::isRevoked);
  }

  private List<String> deniedReasons() {
    return kit.audit.events.stream().filter(ApiKeyDenied.class::isInstance)
        .map(ApiKeyDenied.class::cast).map(ApiKeyDenied::reason).toList();
  }

  private RevokingCredentialChangeListener listener() {
    return RevokingCredentialChangeListener.builder()
        .versionStore(new InMemoryJCustosVersionStore()).apiKeys(keys).build();
  }

  @ParameterizedTest(name = "{0}")
  @EnumSource(value = CredentialStatus.class, names = {"DISABLED", "LOCKED", "COMPROMISED"})
  @DisplayName("the gate denies the key of a closed account as AccountInactive, without revoking")
  void gateDeniesKeyOfClosedAccount(CredentialStatus target) {
    String key = keyOf(ALICE_ID);
    ApiKeyAuthenticationService service = gated(kit.credentials);
    assertTrue(service.checksAccountState());
    assertFalse(plain.checksAccountState());
    assertTrue(service.authenticate(key).isPresent(), "before");

    kit.lifecycle().transition(ALICE, CredentialStatus.ACTIVE, target, "test");

    assertTrue(service.authenticate(key).isEmpty());
    assertEquals(List.of(ApiKeyAuthenticationService.REASON_ACCOUNT_INACTIVE), deniedReasons());
    assertFalse(allRevoked(ALICE_ID), "the gate does not revoke");
    assertTrue(plain.authenticate(key).isPresent(),
        "without the gate the record alone decides, as before 00.87.00");
  }

  @ParameterizedTest(name = "{0}")
  @EnumSource(value = CredentialStatus.class, names = {"DISABLED", "LOCKED", "COMPROMISED"})
  @DisplayName("the listener step revokes the keys of a closed account")
  void listenerRevokesKeysOfClosedAccount(CredentialStatus target) {
    String key = keyOf(ALICE_ID);
    RevokingCredentialChangeListener listener = listener();
    assertTrue(listener.revokesApiKeys());
    CredentialLifecycleService lifecycle = kit.lifecycle().withCredentialChangeListener(listener);

    lifecycle.transition(ALICE, CredentialStatus.ACTIVE, target, "test");

    assertTrue(allRevoked(ALICE_ID));
    assertTrue(plain.authenticate(key).isEmpty());
    assertEquals(List.of("Revoked"), deniedReasons());
  }

  @Test
  @DisplayName("MassCredentialStatusChange revokes the keys of both accounts")
  void massChangeRevokesKeys() {
    String aliceKey = keyOf(ALICE_ID);
    String bobKey = keyOf(BOB_ID);
    MassCredentialStatusChange mass = new MassCredentialStatusChange(kit.credentials, kit.audit,
        kit.clock).withCredentialChangeListener(listener());

    MassCredentialStatusChange.Report report = mass.forceAllToStatus(List.of(ALICE, "bob"),
        CredentialStatus.COMPROMISED, new EmergencyPolicyOverride("INC-SC007",
            EmergencyPolicyOverride.Reason.OTHER, CredentialTestKit.T0.minusSeconds(60),
            CredentialTestKit.T0.plusSeconds(3600), "operator"));

    assertEquals(2, report.changed());
    assertEquals(0, report.revocationFailures());
    assertTrue(plain.authenticate(aliceKey).isEmpty());
    assertTrue(plain.authenticate(bobKey).isEmpty());
    assertTrue(allRevoked(ALICE_ID));
    assertTrue(allRevoked(BOB_ID));
  }

  @Test
  @DisplayName("RF04: an undecidable gate refuses the key without AccountInactive and revokes "
      + "nothing; the next call at ACTIVE succeeds")
  void undecidableGateRefusesWithoutRevoking() {
    String key = keyOf(ALICE_ID);
    AtomicBoolean failNext = new AtomicBoolean(true);
    CredentialStore flaky = (CredentialStore) Proxy.newProxyInstance(
        CredentialStore.class.getClassLoader(), new Class<?>[]{CredentialStore.class},
        (proxy, method, args) -> {
          if (method.getName().equals("findByUsername") && failNext.getAndSet(false)) {
            throw new IllegalStateException("credential store down");
          }
          try {
            return method.invoke(kit.credentials, args);
          } catch (InvocationTargetException failure) {
            throw failure.getCause();
          }
        });
    ApiKeyAuthenticationService service = gated(flaky);

    assertTrue(service.authenticate(key).isEmpty());
    assertFalse(deniedReasons().contains(ApiKeyAuthenticationService.REASON_ACCOUNT_INACTIVE));
    assertFalse(allRevoked(ALICE_ID));
    assertTrue(service.authenticate(key).isPresent());
  }

  @ParameterizedTest(name = "{0}")
  @EnumSource(value = CredentialStatus.class, names = {"MUST_CHANGE", "RESET_PENDING"})
  @DisplayName("no overreaction: a temporary status revokes no key; the gate denies until the "
      + "account is active again (SC007-D1)")
  void temporaryStatusRevokesNothing(CredentialStatus target) {
    String key = keyOf(ALICE_ID);
    ApiKeyAuthenticationService service = gated(kit.credentials);
    CredentialLifecycleService lifecycle = kit.lifecycle()
        .withCredentialChangeListener(listener());

    lifecycle.transition(ALICE, CredentialStatus.ACTIVE, target, "test");

    assertFalse(allRevoked(ALICE_ID), "no key revoked");
    assertTrue(service.authenticate(key).isEmpty());
    assertEquals(List.of(ApiKeyAuthenticationService.REASON_ACCOUNT_INACTIVE), deniedReasons());

    lifecycle.transition(ALICE, target, CredentialStatus.ACTIVE, "back");
    assertTrue(service.authenticate(key).isPresent(), "active again");
  }

  @Test
  @DisplayName("a password change leaves the keys alone by default, revokes them when the cause "
      + "is configured (SC007-D2)")
  void passwordChangeCauses() {
    String key = keyOf(ALICE_ID);
    listener().credentialChanged(ALICE, CredentialChangeListener.Cause.PASSWORD_CHANGED,
        kit.clock.instant());
    assertTrue(plain.authenticate(key).isPresent(), "default causes: kept");

    RevokingCredentialChangeListener strict = RevokingCredentialChangeListener.builder()
        .apiKeys(keys, Set.of(CredentialChangeListener.Cause.PASSWORD_CHANGED)).build();
    strict.credentialChanged(ALICE, CredentialChangeListener.Cause.PASSWORD_CHANGED,
        kit.clock.instant());
    assertTrue(plain.authenticate(key).isEmpty());
    assertTrue(allRevoked(ALICE_ID));
  }

  @Test
  @DisplayName("revoke-nothing diagnosis counts the API-key step; a failing key store fails "
      + "closed with the step named")
  void diagnosisAndFailClosed() {
    keyOf(ALICE_ID);
    RevokingCredentialChangeListener onlyKeys = listener();
    onlyKeys.credentialChanged(ALICE, CredentialChangeListener.Cause.ACCOUNT_DISABLED,
        kit.clock.instant());
    assertTrue(allRevoked(ALICE_ID));
    assertEquals(0L, RevokingListenerProbe.emptyRevocations(onlyKeys));

    ApiKeyStore broken = (ApiKeyStore) Proxy.newProxyInstance(
        ApiKeyStore.class.getClassLoader(), new Class<?>[]{ApiKeyStore.class},
        (proxy, method, args) -> {
          throw new IllegalStateException("key store down");
        });
    RevokingCredentialChangeListener failing = RevokingCredentialChangeListener.builder()
        .versionStore(new InMemoryJCustosVersionStore()).apiKeys(broken).failClosed().build();
    IllegalStateException thrown = assertThrows(IllegalStateException.class,
        () -> failing.credentialChanged(ALICE, CredentialChangeListener.Cause.ACCOUNT_LOCKED,
            kit.clock.instant()));
    assertTrue(thrown.getMessage().contains("api-key"), thrown.getMessage());
  }
}
