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

import eu.jsentinel.jcustos.authentication.InMemoryRefreshTokenStore;
import eu.jsentinel.jcustos.authentication.InMemoryRememberMeTokenStore;
import eu.jsentinel.jcustos.authentication.StoreBackedRememberMeService;
import eu.jsentinel.jcustos.authentication.TokenService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The causes of 00.86.00 for the second factors (Architecture 2.2 and 5.8, TOTP concept A.5):
 * a lost, removed or reset factor retires the sessions and tokens of the account through the
 * shipped {@link RevokingCredentialChangeListener}, like a password change.
 */
@DisplayName("S2a: CredentialChangeListener causes for second factors")
class SecondFactorChangeCauseTest {

  @Test
  @DisplayName("the three causes exist after the account causes")
  void causes() {
    List<CredentialChangeListener.Cause> all = List.of(CredentialChangeListener.Cause.values());
    assertEquals(List.of(
        CredentialChangeListener.Cause.PASSWORD_CHANGED,
        CredentialChangeListener.Cause.PASSWORD_RESET,
        CredentialChangeListener.Cause.ACCOUNT_DISABLED,
        CredentialChangeListener.Cause.ACCOUNT_LOCKED,
        CredentialChangeListener.Cause.ACCOUNT_COMPROMISED,
        CredentialChangeListener.Cause.SECURITY_KEYS_RESET,
        CredentialChangeListener.Cause.SECURITY_KEY_REMOVED,
        CredentialChangeListener.Cause.TOTP_RESET), all);
  }

  @ParameterizedTest
  @EnumSource(value = CredentialStatus.class)
  @DisplayName("no account status maps to a second-factor cause")
  void forStatusUnchanged(CredentialStatus status) {
    CredentialChangeListener.Cause.forStatus(status).ifPresent(cause -> assertTrue(
        cause.name().startsWith("ACCOUNT_"), status + " -> " + cause));
  }

  @ParameterizedTest
  @EnumSource(value = CredentialChangeListener.Cause.class,
      names = {"SECURITY_KEYS_RESET", "SECURITY_KEY_REMOVED", "TOTP_RESET"})
  @DisplayName("the shipped listener retires sessions, remember-me and refresh tokens")
  void revokes(CredentialChangeListener.Cause cause) {
    CredentialTestKit kit = new CredentialTestKit();
    InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
    StoreBackedRememberMeService rememberMe = new StoreBackedRememberMeService(
        new InMemoryRememberMeTokenStore(), new Sha256TokenHasher());
    TokenService tokens = new TokenService(
        new InMemoryRefreshTokenStore(), new Sha256TokenHasher(), kit.audit);
    SubjectId alice = SubjectId.of("alice");
    StoreBackedRememberMeService.IssuedToken cookie = rememberMe.issue(alice, Duration.ofDays(1));
    TokenService.TokenPair pair = tokens.issue(alice);
    RevokingCredentialChangeListener listener = RevokingCredentialChangeListener.builder()
        .versionStore(versions).rememberMe(rememberMe).refreshTokens(tokens).build();

    listener.credentialChanged("alice", cause, kit.clock.instant());

    assertEquals(new JCustosVersion(1),
        versions.current(new JCustosVersionKey(TenantId.DEFAULT, alice)));
    assertTrue(rememberMe.validate(cookie.plainToken()).isEmpty());
    assertTrue(tokens.rotate(pair.refreshToken()).isEmpty());
    assertEquals(0L, listener.emptyRevocationCount());
  }
}
