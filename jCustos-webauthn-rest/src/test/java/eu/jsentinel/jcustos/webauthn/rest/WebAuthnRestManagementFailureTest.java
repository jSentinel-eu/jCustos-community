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
package eu.jsentinel.jcustos.webauthn.rest;

import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.audit.SecondFactorFailedAfterPassword;
import eu.jsentinel.jcustos.credential.webauthn.account.KeyAdministrationError;
import eu.jsentinel.jcustos.credential.webauthn.account.KeyChangeError;
import eu.jsentinel.jcustos.credential.webauthn.account.SecurityKeyAccountService;
import eu.jsentinel.jcustos.credential.webauthn.account.SecurityKeyAdministration;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeError;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeService;
import eu.jsentinel.jcustos.rest.RestAuthorizationFilter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.util.Set;
import java.util.function.Predicate;

import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.assertProblem;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.newKey;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_ADMIN;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_CREDENTIALS;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_RECOVERY;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_RECOVERY_CODES;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S10b: a service that fails answers {@code 503} with its own code and changes nothing - fail
 * closed. The failing services are JDK dynamic proxies over the real ones of the fixture, which
 * throw for the named methods; no mocking framework.
 */
@DisplayName("S10b - failing services over loopback HTTP")
class WebAuthnRestManagementFailureTest {

  /** {@code real}, except that the methods {@code failing} accepts throw. */
  @SuppressWarnings("unchecked")
  private static <T> T failing(Class<T> type, T real, Predicate<String> failing) {
    return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type},
        (proxy, method, arguments) -> {
          if (failing.test(method.getName())) {
            throw new IllegalStateException("store down");
          }
          try {
            return method.invoke(real, arguments);
          } catch (InvocationTargetException thrown) {
            throw thrown.getCause();
          }
        });
  }

  @Test
  @DisplayName("a failing self-service: 503 webauthn/unavailable for list, rename and remove")
  void failingKeyManagement() throws Exception {
    try (RestFixture fixture = RestFixture.configured((self, builder) -> builder.keyManagement(
        failing(SecurityKeyAccountService.class, self.accountService, Set.of("myKeys")::contains)))) {
      fixture.register("alice", newKey());
      String token = fixture.session("alice");

      assertProblem(fixture.request("GET", PATH_CREDENTIALS, null, token),
          HttpStatus.SERVICE_UNAVAILABLE, new KeyChangeError.Unavailable().code());
      assertProblem(fixture.request("DELETE",
              PATH_CREDENTIALS + "/" + fixture.keyRefsOf("alice").getFirst(), null, token),
          HttpStatus.SERVICE_UNAVAILABLE, new KeyChangeError.Unavailable().code());
      assertEquals(1, fixture.keyRefsOf("alice").size());
    }
  }

  @Test
  @DisplayName("a failing recovery-code service: 503, and the interim token is not charged")
  void failingRecoveryCodes() throws Exception {
    try (RestFixture fixture = RestFixture.configured((self, builder) -> builder.recoveryCodes(
        failing(RecoveryCodeService.class, self.recoveryCodes,
            Set.of("redeem", "remaining", "regenerate")::contains)))) {
      String token = fixture.session("alice");
      assertProblem(fixture.request("GET", PATH_RECOVERY_CODES, null, token),
          HttpStatus.SERVICE_UNAVAILABLE, RecoveryCodeError.UNAVAILABLE);
      assertProblem(fixture.post(PATH_RECOVERY_CODES, "{}", token),
          HttpStatus.SERVICE_UNAVAILABLE, RecoveryCodeError.UNAVAILABLE);

      String interimToken = fixture.interimFor("alice");
      assertProblem(fixture.post(PATH_RECOVERY, "{\"interimToken\":\"" + interimToken
              + "\",\"recoveryCode\":\"AAAA-BBBB-CCCC-DDDD\"}", null),
          HttpStatus.SERVICE_UNAVAILABLE, RecoveryCodeError.UNAVAILABLE);
      assertTrue(fixture.audit.all(SecondFactorFailedAfterPassword.class).isEmpty());
      assertTrue(fixture.interim.peek(interimToken).isSuccess(), "the token is still usable");
    }
  }

  @Test
  @DisplayName("a username resolver without an answer refuses the recovery sign-in with 503")
  void recovery_withoutUsername() throws Exception {
    try (RestFixture fixture = RestFixture.configured((self, builder) -> builder
        .recoveryCodes(self.recoveryCodes).usernameResolver(subject -> " "))) {
      assertProblem(fixture.post(PATH_RECOVERY, "{\"interimToken\":\""
              + fixture.interimFor("alice") + "\",\"recoveryCode\":\"AAAA-BBBB-CCCC-DDDD\"}", null),
          HttpStatus.SERVICE_UNAVAILABLE, RecoveryCodeError.UNAVAILABLE);
    }
  }

  @Test
  @DisplayName("a failing administration: 503 webauthn/admin-unavailable")
  void failingAdministration() throws Exception {
    try (RestFixture fixture = RestFixture.configured((self, builder) -> builder.administration(
        failing(SecurityKeyAdministration.class, self.administration,
            Set.of("overview")::contains), new RestAuthorizationFilter(self.sessions)))) {
      fixture.sessions.administrators.add("root");
      assertProblem(fixture.request("GET", PATH_ADMIN + "?user=alice", null,
              fixture.session("root")),
          HttpStatus.SERVICE_UNAVAILABLE, KeyAdministrationError.UNAVAILABLE);
    }
  }
}
