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
package eu.jsentinel.jcustos.credential.lifecycle;

import eu.jsentinel.jcustos.authentication.InMemoryRefreshTokenStore;
import eu.jsentinel.jcustos.authentication.InMemoryRememberMeTokenStore;
import eu.jsentinel.jcustos.authentication.StoreBackedRememberMeService;
import eu.jsentinel.jcustos.authentication.TokenService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener;
import eu.jsentinel.jcustos.credential.reset.PasswordResetConsumeResult;
import eu.jsentinel.jcustos.credential.reset.PasswordResetService;
import eu.jsentinel.jcustos.credential.reset.ResetTokenCreationResult;
import eu.jsentinel.jcustos.credential.reset.ResetTokenRecord;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStatus;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.CredentialUpdateResult;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB20 (CWE-613, CWE-284, CWE-640): a status change to {@code COMPROMISED},
 * {@code DISABLED} or {@code LOCKED} through
 * {@link CredentialLifecycleService#transition} ends what the account held
 * before - the security version of its sessions, its remember-me and refresh
 * tokens - and, with a {@code ResetTokenStore} wired, its open reset links. Real
 * in-memory stores, the real hashing pipeline and token services, a recording
 * audit sink and a clock the test moves by hand; no test doubles.
 */
@DisplayName("SB20 — a status change through the lifecycle service revokes what the account held")
class CredentialLifecycleServiceRevocationTest {

  private static final String ALICE = "alice";
  private static final SubjectId ALICE_ID = SubjectId.of(ALICE);
  private static final JCustosVersionKey ALICE_KEY =
      new JCustosVersionKey(TenantId.DEFAULT, ALICE_ID);
  private static final Duration TTL = Duration.ofDays(30);
  private static final Duration LINK_TTL = Duration.ofMinutes(15);

  /** Sessions, remember-me and refresh tokens of one test, on real stores. */
  private static final class Artefacts {
    final InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
    final TokenService tokens;
    final StoreBackedRememberMeService rememberMe;

    Artefacts(CredentialTestKit kit) {
      Supplier<String> source = tokenSource();
      tokens = new TokenService(new InMemoryRefreshTokenStore(), new Sha256TokenHasher(),
          kit.audit, TenantId.DEFAULT, kit.clock, source, Duration.ofMinutes(15), TTL);
      rememberMe = new StoreBackedRememberMeService(new InMemoryRememberMeTokenStore(),
          new Sha256TokenHasher(), TenantId.DEFAULT, kit.clock, source, kit.audit);
    }

    RevokingCredentialChangeListener listener() {
      return RevokingCredentialChangeListener.builder().versionStore(versions)
          .rememberMe(rememberMe).refreshTokens(tokens).build();
    }
  }

  private static Supplier<String> tokenSource() {
    SecureRandom random = new SecureRandom();
    return () -> {
      byte[] bytes = new byte[32];
      random.nextBytes(bytes);
      return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    };
  }

  private static CredentialTestKit kitWithAlice() {
    CredentialTestKit kit = new CredentialTestKit();
    kit.register(ALICE, "alices password", CredentialStatus.ACTIVE);
    return kit;
  }

  @Nested
  @DisplayName("1. the listener revokes sessions, remember-me and refresh tokens")
  class Listener {

    @ParameterizedTest(name = "ACTIVE -> {0}")
    @EnumSource(value = CredentialStatus.class, names = {"COMPROMISED", "DISABLED", "LOCKED"})
    @DisplayName("the security version rises by one, no token validates or rotates")
    void shutdownRevokes(CredentialStatus target) {
      CredentialTestKit kit = kitWithAlice();
      Artefacts artefacts = new Artefacts(kit);
      CredentialLifecycleService lifecycle =
          kit.lifecycle().withCredentialChangeListener(artefacts.listener());
      String refresh = artefacts.tokens.issue(ALICE_ID).refreshToken();
      String cookie = artefacts.rememberMe.issue(ALICE_ID, TTL).plainToken();
      long before = artefacts.versions.current(ALICE_KEY).value();

      assertInstanceOf(CredentialUpdateResult.Updated.class,
          lifecycle.transition(ALICE, CredentialStatus.ACTIVE, target, "incident"));

      assertEquals(before + 1, artefacts.versions.current(ALICE_KEY).value(),
          "every session that captured the old version must drift");
      assertTrue(artefacts.rememberMe.validate(cookie).isEmpty());
      assertTrue(artefacts.rememberMe.rotate(cookie).isEmpty());
      assertTrue(artefacts.tokens.rotate(refresh).isEmpty());
    }

    @ParameterizedTest(name = "ACTIVE -> {0}")
    @EnumSource(value = CredentialStatus.class, names = {"MUST_CHANGE", "REHASH_REQUIRED"})
    @DisplayName("statuses that still let the account sign in revoke nothing")
    void signInStatusesKeepTheArtefacts(CredentialStatus target) {
      CredentialTestKit kit = kitWithAlice();
      Artefacts artefacts = new Artefacts(kit);
      CredentialLifecycleService lifecycle =
          kit.lifecycle().withCredentialChangeListener(artefacts.listener());
      String refresh = artefacts.tokens.issue(ALICE_ID).refreshToken();
      String cookie = artefacts.rememberMe.issue(ALICE_ID, TTL).plainToken();
      long before = artefacts.versions.current(ALICE_KEY).value();

      assertInstanceOf(CredentialUpdateResult.Updated.class,
          lifecycle.transition(ALICE, CredentialStatus.ACTIVE, target, "policy"));

      assertEquals(before, artefacts.versions.current(ALICE_KEY).value());
      assertTrue(artefacts.rememberMe.rotate(cookie).isPresent());
      assertTrue(artefacts.tokens.rotate(refresh).isPresent());
    }

    @Test
    @DisplayName("a transition requested as 'ALICE' revokes the artefacts of subject 'alice'")
    void otherSpellingRevokesTheStoredAccount() {
      CredentialTestKit kit = kitWithAlice();
      Artefacts artefacts = new Artefacts(kit);
      CredentialLifecycleService lifecycle =
          kit.lifecycle().withCredentialChangeListener(artefacts.listener());
      String refresh = artefacts.tokens.issue(ALICE_ID).refreshToken();
      String cookie = artefacts.rememberMe.issue(ALICE_ID, TTL).plainToken();
      long before = artefacts.versions.current(ALICE_KEY).value();

      assertInstanceOf(CredentialUpdateResult.Updated.class,
          lifecycle.transition("ALICE", CredentialStatus.ACTIVE, CredentialStatus.DISABLED,
              "offboarding"));

      assertEquals(before + 1, artefacts.versions.current(ALICE_KEY).value());
      assertTrue(artefacts.rememberMe.rotate(cookie).isEmpty());
      assertTrue(artefacts.tokens.rotate(refresh).isEmpty());
    }

    @Test
    @DisplayName("without a listener the transition revokes nothing - the behaviour before 00.84.30")
    void withoutListenerNothingIsRevoked() {
      CredentialTestKit kit = kitWithAlice();
      Artefacts artefacts = new Artefacts(kit);
      String refresh = artefacts.tokens.issue(ALICE_ID).refreshToken();

      assertInstanceOf(CredentialUpdateResult.Updated.class,
          kit.lifecycle().transition(ALICE, CredentialStatus.ACTIVE, CredentialStatus.DISABLED,
              "offboarding"));

      assertEquals(0L, artefacts.versions.current(ALICE_KEY).value());
      assertTrue(artefacts.tokens.rotate(refresh).isPresent());
    }
  }

  @Nested
  @DisplayName("2. open reset links are retired with DISABLED and COMPROMISED")
  class ResetLinks {

    private PasswordResetService resetService(CredentialTestKit kit,
                                              CredentialLifecycleService lifecycle) {
      return new PasswordResetService(kit.credentials, kit.resetTokens, kit.digests, kit.hashing,
          kit.validator, kit.inputPolicy, lifecycle, kit.clock, kit.audit);
    }

    private String link(PasswordResetService reset, String username) {
      return assertInstanceOf(ResetTokenCreationResult.Created.class,
          reset.issue(username, LINK_TTL)).token().encode();
    }

    private List<ResetTokenStatus> linkStatuses(CredentialTestKit kit) {
      return kit.resetTokens.findByUsername(ALICE).stream()
          .map(ResetTokenRecord::status).toList();
    }

    @Test
    @DisplayName("a link requested before DISABLED is dead after the account is re-enabled")
    void disableThenEnableKillsTheLink() {
      CredentialTestKit kit = kitWithAlice();
      CredentialLifecycleService lifecycle = kit.lifecycle().withResetTokenStore(kit.resetTokens);
      PasswordResetService reset = resetService(kit, lifecycle);
      String link = link(reset, ALICE);

      lifecycle.transition(ALICE, CredentialStatus.ACTIVE, CredentialStatus.DISABLED, "offboarding");
      lifecycle.transition(ALICE, CredentialStatus.DISABLED, CredentialStatus.ACTIVE, "rehired");

      assertSame(PasswordResetConsumeResult.Failed.INSTANCE,
          reset.consume(link, SecretValue.ofString("password through the old link")));
      assertTrue(kit.passwordIs(ALICE, "alices password"));
      assertEquals(List.of(ResetTokenStatus.EXPIRED), linkStatuses(kit));
    }

    @Test
    @DisplayName("a link requested before COMPROMISED cannot replace the password once the account is MUST_CHANGE")
    void compromiseKillsTheEarlierLink() {
      CredentialTestKit kit = kitWithAlice();
      CredentialLifecycleService lifecycle = kit.lifecycle().withResetTokenStore(kit.resetTokens);
      PasswordResetService reset = resetService(kit, lifecycle);
      String link = link(reset, ALICE);

      lifecycle.transition(ALICE, CredentialStatus.ACTIVE, CredentialStatus.COMPROMISED, "incident");
      lifecycle.transition(ALICE, CredentialStatus.COMPROMISED, CredentialStatus.MUST_CHANGE,
          "forced change");

      assertSame(PasswordResetConsumeResult.Failed.INSTANCE,
          reset.consume(link, SecretValue.ofString("password through the old link")));
      assertTrue(kit.passwordIs(ALICE, "alices password"));
    }

    @Test
    @DisplayName("the retirement is addressed with the stored spelling of the account")
    void otherSpellingRetiresTheStoredAccountsLinks() {
      CredentialTestKit kit = kitWithAlice();
      CredentialLifecycleService lifecycle = kit.lifecycle().withResetTokenStore(kit.resetTokens);
      link(resetService(kit, lifecycle), ALICE);

      lifecycle.transition(" Alice ", CredentialStatus.ACTIVE, CredentialStatus.DISABLED, "x");

      assertEquals(List.of(ResetTokenStatus.EXPIRED), linkStatuses(kit));
    }

    @Test
    @DisplayName("LOCKED keeps the link: a temporary lock-out does not stop the owner's reset")
    void lockKeepsTheLink() {
      CredentialTestKit kit = kitWithAlice();
      CredentialLifecycleService lifecycle = kit.lifecycle().withResetTokenStore(kit.resetTokens);
      PasswordResetService reset = resetService(kit, lifecycle);
      String link = link(reset, ALICE);

      lifecycle.transition(ALICE, CredentialStatus.ACTIVE, CredentialStatus.LOCKED, "throttle");

      assertInstanceOf(PasswordResetConsumeResult.Succeeded.class,
          reset.consume(link, SecretValue.ofString("a fresh password for alice")));
    }

    @Test
    @DisplayName("RESET_PENDING -> COMPROMISED keeps the links the reset service issued out of COMPROMISED")
    void resetPathOutOfCompromiseKeepsItsLink() {
      CredentialTestKit kit = new CredentialTestKit();
      kit.register(ALICE, "alices password", CredentialStatus.COMPROMISED);
      CredentialLifecycleService lifecycle = kit.lifecycle().withResetTokenStore(kit.resetTokens);
      PasswordResetService reset = resetService(kit, lifecycle);
      String link = link(reset, ALICE);
      assertEquals(CredentialStatus.RESET_PENDING, kit.status(ALICE));

      lifecycle.transition(ALICE, CredentialStatus.RESET_PENDING, CredentialStatus.COMPROMISED,
          "operator");

      assertEquals(List.of(ResetTokenStatus.ISSUED), linkStatuses(kit),
          "the link requested after the compromise is the way out of it");
      // the reset service takes the account back to RESET_PENDING once more on the next
      // request; here the operator does it, and the link still resets the password
      lifecycle.transition(ALICE, CredentialStatus.COMPROMISED, CredentialStatus.RESET_PENDING,
          "operator");
      assertInstanceOf(PasswordResetConsumeResult.Succeeded.class,
          reset.consume(link, SecretValue.ofString("a fresh password for alice")));
    }

    @Test
    @DisplayName("RESET_PENDING set by an administrator on a usable account: COMPROMISED retires its links")
    void administrativeResetPendingRetiresOnCompromise() {
      CredentialTestKit kit = kitWithAlice();
      CredentialLifecycleService lifecycle = kit.lifecycle().withResetTokenStore(kit.resetTokens);
      PasswordResetService reset = resetService(kit, lifecycle);
      lifecycle.transition(ALICE, CredentialStatus.ACTIVE, CredentialStatus.RESET_PENDING, "admin");
      link(reset, ALICE);

      lifecycle.transition(ALICE, CredentialStatus.RESET_PENDING, CredentialStatus.COMPROMISED,
          "incident");

      assertEquals(List.of(ResetTokenStatus.EXPIRED), linkStatuses(kit));
    }

    @Test
    @DisplayName("the reset service on a wired lifecycle: a lapsed link returns the account, a new one still resets")
    void lapsedResetStillWorksOnAWiredLifecycle() {
      CredentialTestKit kit = new CredentialTestKit();
      kit.register(ALICE, "alices password", CredentialStatus.COMPROMISED);
      CredentialLifecycleService lifecycle = kit.lifecycle().withResetTokenStore(kit.resetTokens);
      PasswordResetService reset = resetService(kit, lifecycle);
      link(reset, ALICE);
      kit.clock.advance(LINK_TTL.plusMinutes(1));

      assertEquals(CredentialStatus.COMPROMISED, reset.releaseLapsedReset(ALICE).orElseThrow());

      String fresh = link(reset, ALICE);
      assertEquals(CredentialStatus.RESET_PENDING, kit.status(ALICE));
      assertInstanceOf(PasswordResetConsumeResult.Succeeded.class,
          reset.consume(fresh, SecretValue.ofString("a fresh password for alice")));
      assertTrue(kit.passwordIs(ALICE, "a fresh password for alice"));
    }

    @Test
    @DisplayName("without a ResetTokenStore the link survives - the behaviour before 00.84.30")
    void withoutStoreTheLinkSurvives() {
      CredentialTestKit kit = kitWithAlice();
      CredentialLifecycleService lifecycle = kit.lifecycle();
      PasswordResetService reset = resetService(kit, lifecycle);
      String link = link(reset, ALICE);

      lifecycle.transition(ALICE, CredentialStatus.ACTIVE, CredentialStatus.DISABLED, "x");
      lifecycle.transition(ALICE, CredentialStatus.DISABLED, CredentialStatus.ACTIVE, "x");

      assertFalse(linkStatuses(kit).contains(ResetTokenStatus.EXPIRED));
      assertInstanceOf(PasswordResetConsumeResult.Succeeded.class,
          reset.consume(link, SecretValue.ofString("a fresh password for alice")));
    }
  }
}
