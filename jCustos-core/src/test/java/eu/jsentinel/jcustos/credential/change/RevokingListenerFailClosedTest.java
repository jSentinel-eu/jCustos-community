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
package eu.jsentinel.jcustos.credential.change;

import eu.jsentinel.jcustos.authentication.InMemoryRememberMeTokenStore;
import eu.jsentinel.jcustos.authentication.RememberMeTokenStore;
import eu.jsentinel.jcustos.authentication.StoreBackedRememberMeService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Duration;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RF01 of 00.86.00: {@link RevokingCredentialChangeListener.Builder#failClosed()} lets the flows
 * that depend on the revocation see a failed step. Real in-memory stores; the failing ones are
 * JDK dynamic proxies over them.
 */
@DisplayName("RF01: RevokingCredentialChangeListener fail-closed mode")
class RevokingListenerFailClosedTest {

  static final Instant AT = Instant.parse("2026-12-14T09:00:00Z");
  static final SubjectId ALICE = SubjectId.of("alice");
  static final JCustosVersionKey ALICE_VERSION = new JCustosVersionKey(TenantId.DEFAULT, ALICE);

  final InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();

  @SuppressWarnings("unchecked")
  static <T> T failing(Class<T> type, T delegate, String failingMethod) {
    return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type},
        (proxy, method, args) -> {
          if (method.getName().equals(failingMethod)) {
            throw new IllegalStateException(failingMethod + " down");
          }
          try {
            return method.invoke(delegate, args);
          } catch (InvocationTargetException e) {
            throw e.getCause();
          }
        });
  }

  @Test
  @DisplayName("by default a failing version store is logged only")
  void default_swallowsTheFailure() {
    RevokingCredentialChangeListener lenient = RevokingCredentialChangeListener.builder()
        .versionStore(failing(JCustosVersionStore.class, versions, "increment")).build();

    assertFalse(lenient.failsClosed());
    assertDoesNotThrow(() -> lenient.credentialChanged("alice",
        CredentialChangeListener.Cause.SECURITY_KEYS_RESET, AT));
  }

  @Test
  @DisplayName("fail-closed: a failing version store is reported after every other step ran")
  void failClosed_reportsTheFailedStep_afterRunningTheOthers() {
    StoreBackedRememberMeService rememberMe = new StoreBackedRememberMeService(
        new InMemoryRememberMeTokenStore(), new Sha256TokenHasher());
    String cookie = rememberMe.issue(ALICE, Duration.ofDays(1)).plainToken();
    RevokingCredentialChangeListener strict = RevokingCredentialChangeListener.builder()
        .versionStore(failing(JCustosVersionStore.class, versions, "increment"))
        .rememberMe(rememberMe).failClosed().build();
    assertTrue(strict.failsClosed());

    IllegalStateException reported = assertThrows(IllegalStateException.class,
        () -> strict.credentialChanged("alice",
            CredentialChangeListener.Cause.SECURITY_KEYS_RESET, AT));

    assertTrue(reported.getMessage().contains("security-version"), reported.getMessage());
    assertFalse(reported.getMessage().contains("remember-me"), reported.getMessage());
    assertTrue(rememberMe.validate(cookie).isEmpty(), "the remember-me step still ran");
  }

  @Test
  @DisplayName("fail-closed: a failing remember-me store is reported, the version is still raised")
  void failClosed_reportsAFailedTokenStep() {
    InMemoryRememberMeTokenStore tokens = new InMemoryRememberMeTokenStore();
    StoreBackedRememberMeService rememberMe = new StoreBackedRememberMeService(
        failing(RememberMeTokenStore.class, tokens, "deleteBySubject"), new Sha256TokenHasher());
    RevokingCredentialChangeListener strict = RevokingCredentialChangeListener.builder()
        .versionStore(versions).rememberMe(rememberMe).failClosed().build();

    IllegalStateException reported = assertThrows(IllegalStateException.class,
        () -> strict.credentialChanged("alice", CredentialChangeListener.Cause.PASSWORD_RESET,
            AT));

    assertTrue(reported.getMessage().contains("remember-me"), reported.getMessage());
    assertEquals(new JCustosVersion(1), versions.current(ALICE_VERSION));
  }

  @Test
  @DisplayName("fail-closed: a working listener returns normally")
  void failClosed_success_returnsNormally() {
    RevokingCredentialChangeListener strict = RevokingCredentialChangeListener.builder()
        .versionStore(versions).failClosed().build();

    assertDoesNotThrow(() -> strict.credentialChanged("alice",
        CredentialChangeListener.Cause.SECURITY_KEYS_RESET, AT));
    assertEquals(new JCustosVersion(1), versions.current(ALICE_VERSION));
    assertTrue(strict.endsSessions());
  }

  @Test
  @DisplayName("fail-closed needs the version store; without one the listener ends no session")
  void failClosed_withoutVersionStore_isRefused() {
    assertThrows(IllegalStateException.class,
        () -> RevokingCredentialChangeListener.builder().failClosed().build());
    assertFalse(RevokingCredentialChangeListener.builder().build().endsSessions());
  }
}
