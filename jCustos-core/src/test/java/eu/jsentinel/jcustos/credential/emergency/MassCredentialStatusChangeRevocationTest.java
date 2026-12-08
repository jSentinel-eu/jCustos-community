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
package eu.jsentinel.jcustos.credential.emergency;

import eu.jsentinel.jcustos.authentication.InMemoryRefreshTokenStore;
import eu.jsentinel.jcustos.authentication.InMemoryRememberMeTokenStore;
import eu.jsentinel.jcustos.authentication.StoreBackedRememberMeService;
import eu.jsentinel.jcustos.authentication.TokenService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener;
import eu.jsentinel.jcustos.credential.reset.InMemoryResetTokenStore;
import eu.jsentinel.jcustos.credential.reset.PasswordResetConsumeResult;
import eu.jsentinel.jcustos.credential.reset.PasswordResetService;
import eu.jsentinel.jcustos.credential.reset.ResetTokenCreationResult;
import eu.jsentinel.jcustos.credential.reset.ResetTokenRecord;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStatus;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStore;
import eu.jsentinel.jcustos.credential.reset.ResetTokenUpdateResult;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB20 (CWE-613, CWE-284, CWE-640): the incident-response bulk path
 * {@link MassCredentialStatusChange#forceAllToStatus} revokes the sessions,
 * remember-me and refresh tokens of every account it shuts, retires their open
 * reset links when a {@code ResetTokenStore} is wired, and reports a failing
 * step in {@link MassCredentialStatusChange.Report#revocationFailures()}
 * without stopping. Real in-memory stores and services; the failing listener
 * is a plain lambda.
 */
@DisplayName("SB20 — the mass status change revokes what the shut accounts held")
class MassCredentialStatusChangeRevocationTest {

  private static final SubjectId ALICE = SubjectId.of("alice");
  private static final SubjectId BOB = SubjectId.of("bob");
  private static final Duration TTL = Duration.ofDays(30);
  private static final Duration LINK_TTL = Duration.ofMinutes(15);

  private final CredentialTestKit kit = new CredentialTestKit();
  private final InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
  private final TokenService tokens;
  private final StoreBackedRememberMeService rememberMe;

  MassCredentialStatusChangeRevocationTest() {
    kit.register("alice", "alices password", CredentialStatus.ACTIVE);
    kit.register("bob", "bobs password", CredentialStatus.ACTIVE);
    Supplier<String> source = tokenSource();
    tokens = new TokenService(new InMemoryRefreshTokenStore(), new Sha256TokenHasher(),
        kit.audit, TenantId.DEFAULT, kit.clock, source, Duration.ofMinutes(15), TTL);
    rememberMe = new StoreBackedRememberMeService(new InMemoryRememberMeTokenStore(),
        new Sha256TokenHasher(), TenantId.DEFAULT, kit.clock, source, kit.audit);
  }

  private static Supplier<String> tokenSource() {
    SecureRandom random = new SecureRandom();
    return () -> {
      byte[] bytes = new byte[32];
      random.nextBytes(bytes);
      return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    };
  }

  private RevokingCredentialChangeListener revoking() {
    return RevokingCredentialChangeListener.builder().versionStore(versions)
        .rememberMe(rememberMe).refreshTokens(tokens).build();
  }

  private MassCredentialStatusChange mass() {
    return new MassCredentialStatusChange(kit.credentials, kit.audit, kit.clock);
  }

  private long version(SubjectId subject) {
    return versions.current(new JCustosVersionKey(TenantId.DEFAULT, subject)).value();
  }

  private static EmergencyPolicyOverride override() {
    return new EmergencyPolicyOverride(
        "INC-SB20",
        EmergencyPolicyOverride.Reason.OTHER,
        CredentialTestKit.T0.minusSeconds(60),
        CredentialTestKit.T0.plusSeconds(3600),
        "operator");
  }

  private PasswordResetService resetService() {
    return new PasswordResetService(kit.credentials, kit.resetTokens, kit.digests, kit.hashing,
        kit.validator, kit.inputPolicy, kit.lifecycle(), kit.clock, kit.audit);
  }

  private static String link(PasswordResetService reset, String username) {
    return assertInstanceOf(ResetTokenCreationResult.Created.class,
        reset.issue(username, LINK_TTL)).token().encode();
  }

  @Test
  @DisplayName("DISABLED for alice and bob: both versions rise, every token is dead, no failure")
  void disableRevokesBothAccounts() {
    String aliceRefresh = tokens.issue(ALICE).refreshToken();
    String aliceCookie = rememberMe.issue(ALICE, TTL).plainToken();
    String bobRefresh = tokens.issue(BOB).refreshToken();
    String bobCookie = rememberMe.issue(BOB, TTL).plainToken();

    MassCredentialStatusChange.Report report = mass()
        .withCredentialChangeListener(revoking())
        .forceAllToStatus(List.of("alice", "bob"), CredentialStatus.DISABLED, override());

    assertEquals(2, report.changed());
    assertEquals(0, report.revocationFailures());
    assertEquals(1L, version(ALICE));
    assertEquals(1L, version(BOB));
    assertTrue(tokens.rotate(aliceRefresh).isEmpty());
    assertTrue(tokens.rotate(bobRefresh).isEmpty());
    assertTrue(rememberMe.validate(aliceCookie).isEmpty());
    assertTrue(rememberMe.rotate(bobCookie).isEmpty());
  }

  @Test
  @DisplayName("a listener that throws for bob: the run ends, alice is revoked, one revocation failure")
  void failingListenerForBobIsCounted() {
    String aliceRefresh = tokens.issue(ALICE).refreshToken();
    String bobRefresh = tokens.issue(BOB).refreshToken();
    RevokingCredentialChangeListener revoking = revoking();
    CredentialChangeListener failingForBob = (username, cause, at) -> {
      if ("bob".equals(username)) {
        throw new IllegalStateException("token store unavailable");
      }
      revoking.credentialChanged(username, cause, at);
    };

    MassCredentialStatusChange.Report report = mass()
        .withCredentialChangeListener(failingForBob)
        .forceAllToStatus(List.of("alice", "bob"), CredentialStatus.DISABLED, override());

    assertEquals(2, report.changed());
    assertEquals(1, report.revocationFailures());
    assertEquals(CredentialStatus.DISABLED, kit.status("bob"));
    assertTrue(tokens.rotate(aliceRefresh).isEmpty());
    assertTrue(tokens.rotate(bobRefresh).isPresent(), "bob's listener failed - reported, not hidden");
  }

  @Test
  @DisplayName("usernames in another spelling address the stored accounts")
  void otherSpellingAddressesTheStoredAccounts() {
    String aliceRefresh = tokens.issue(ALICE).refreshToken();

    MassCredentialStatusChange.Report report = mass()
        .withCredentialChangeListener(revoking())
        .forceAllToStatus(List.of("ALICE"), CredentialStatus.COMPROMISED, override());

    assertEquals(1, report.changed());
    assertEquals(1L, version(ALICE));
    assertTrue(tokens.rotate(aliceRefresh).isEmpty());
  }

  @Test
  @DisplayName("with a ResetTokenStore: links requested before DISABLED stay dead after re-enabling")
  void resetLinksAreRetired() {
    PasswordResetService reset = resetService();
    String aliceLink = link(reset, "alice");
    String bobLink = link(reset, "bob");

    MassCredentialStatusChange.Report report = mass()
        .withResetTokenStore(kit.resetTokens)
        .forceAllToStatus(List.of("alice", "bob"), CredentialStatus.DISABLED, override());
    assertEquals(0, report.revocationFailures());
    kit.lifecycle().transition("alice", CredentialStatus.DISABLED, CredentialStatus.ACTIVE, "x");

    assertSame(PasswordResetConsumeResult.Failed.INSTANCE,
        reset.consume(aliceLink, SecretValue.ofString("password through the old link")));
    assertTrue(kit.passwordIs("alice", "alices password"));
    for (String user : List.of("alice", "bob")) {
      assertEquals(List.of(ResetTokenStatus.EXPIRED), kit.resetTokens.findByUsername(user).stream()
          .map(ResetTokenRecord::status).toList(), user);
    }
    // bob stays DISABLED: the reset service refuses his link either way
    assertSame(PasswordResetConsumeResult.Failed.INSTANCE,
        reset.consume(bobLink, SecretValue.ofString("password through the old link")));
  }

  @Test
  @DisplayName("a reset store that fails is counted as a revocation failure; the run goes on")
  void failingResetStoreIsCounted() {
    UnavailableForAlice failing = new UnavailableForAlice(new InMemoryResetTokenStore());

    MassCredentialStatusChange.Report report = mass()
        .withResetTokenStore(failing)
        .withCredentialChangeListener(revoking())
        .forceAllToStatus(List.of("alice", "bob"), CredentialStatus.COMPROMISED, override());

    assertEquals(2, report.changed());
    assertEquals(1, report.revocationFailures());
    assertEquals(1L, version(ALICE), "the listener still ran for alice");
    assertEquals(1L, version(BOB));
  }

  @Test
  @DisplayName("Report built with four, five or six values carries no revocation failure")
  void compatibilityConstructors() {
    assertEquals(0, new MassCredentialStatusChange.Report(1, 2, 3, 4).revocationFailures());
    assertEquals(0, new MassCredentialStatusChange.Report(1, 2, 3, 4, 1).revocationFailures());
    assertEquals(0, new MassCredentialStatusChange.Report(1, 2, 3, 4, 1, 5).revocationFailures());
    assertEquals(15, new MassCredentialStatusChange.Report(1, 2, 3, 4, 1, 5, 1).total());
  }

  /** A real reset store whose lookups fail for alice - the store outage of one account. */
  private static final class UnavailableForAlice implements ResetTokenStore {
    private final ResetTokenStore delegate;

    UnavailableForAlice(ResetTokenStore delegate) {
      this.delegate = delegate;
    }

    @Override
    public void save(ResetTokenRecord record) {
      delegate.save(record);
    }

    @Override
    public Optional<ResetTokenRecord> findBySelector(String selector) {
      return delegate.findBySelector(selector);
    }

    @Override
    public List<ResetTokenRecord> findByUsername(String username) {
      if ("alice".equals(username)) {
        throw new IllegalStateException("reset store unavailable");
      }
      return delegate.findByUsername(username);
    }

    @Override
    public ResetTokenUpdateResult markConsumedIfCurrent(String selector,
                                                        ResetTokenStatus expectedStatus) {
      return delegate.markConsumedIfCurrent(selector, expectedStatus);
    }

    @Override
    public ResetTokenUpdateResult markExpiredIfCurrent(String selector,
                                                       ResetTokenStatus expectedStatus) {
      return delegate.markExpiredIfCurrent(selector, expectedStatus);
    }
  }
}
