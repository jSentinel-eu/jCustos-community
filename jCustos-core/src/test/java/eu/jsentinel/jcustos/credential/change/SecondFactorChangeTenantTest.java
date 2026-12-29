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
package eu.jsentinel.jcustos.credential.change;

import eu.jsentinel.jcustos.authentication.InMemoryRefreshTokenStore;
import eu.jsentinel.jcustos.authentication.InMemoryRememberMeTokenStore;
import eu.jsentinel.jcustos.authentication.StoreBackedRememberMeService;
import eu.jsentinel.jcustos.authentication.TokenService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionCheck;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.JCustosVersionStatus;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC002 (CWE-613, CWE-668): a credential change reported with its tenant raises the security
 * version and revokes the tokens of that tenant, not of the tenant the listener was built for.
 * Real in-memory stores and services; the services of the second factors are covered by
 * {@code TotpChangeTenantTest}, {@code SecurityKeyChangeTenantTest} and
 * {@code EnrolmentLinkChangeTenantTest}.
 */
@DisplayName("SC002: CredentialChangeListener keeps the tenant of the change")
class SecondFactorChangeTenantTest {

  static final TenantId BETA = TenantId.of("beta");
  static final TenantId GAMMA = TenantId.of("gamma");
  static final SubjectId BOB = SubjectId.of("bob");
  static final JCustosVersionKey BETA_BOB = new JCustosVersionKey(BETA, BOB);
  static final JCustosVersionKey DEFAULT_BOB = new JCustosVersionKey(TenantId.DEFAULT, BOB);
  static final Instant AT = CredentialTestKit.T0;

  final CredentialTestKit kit = new CredentialTestKit();
  final InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
  final JCustosVersionCheck check = new JCustosVersionCheck(versions);
  final InMemoryRememberMeTokenStore rememberMeStore = new InMemoryRememberMeTokenStore();
  final InMemoryRefreshTokenStore refreshStore = new InMemoryRefreshTokenStore();

  private PrintStream originalErr;
  private ByteArrayOutputStream stderr;

  @BeforeEach
  void captureStderr() {
    originalErr = System.err;
    stderr = new ByteArrayOutputStream();
    System.setErr(new PrintStream(stderr, true, StandardCharsets.UTF_8));
  }

  @AfterEach
  void restoreStderr() {
    System.setErr(originalErr);
  }

  static Supplier<String> tokenSource() {
    SecureRandom random = new SecureRandom();
    return () -> {
      byte[] bytes = new byte[32];
      random.nextBytes(bytes);
      return HexFormat.of().formatHex(bytes);
    };
  }

  StoreBackedRememberMeService rememberMe(TenantId tenant) {
    return new StoreBackedRememberMeService(rememberMeStore, new Sha256TokenHasher(), tenant,
        kit.clock, tokenSource());
  }

  TokenService refreshTokens(TenantId tenant) {
    return new TokenService(refreshStore, new Sha256TokenHasher(), kit.audit, tenant, kit.clock,
        tokenSource(), Duration.ofMinutes(15), Duration.ofDays(30));
  }

  @Test
  @DisplayName("a change in beta raises version(beta,bob), the session of bob@beta drifts")
  void versionOfTheChangedTenant() {
    RevokingCredentialChangeListener listener = RevokingCredentialChangeListener.builder()
        .versionStore(versions).failClosed().build();
    JCustosVersion betaSnapshot = versions.current(BETA_BOB);
    JCustosVersion defaultSnapshot = versions.current(DEFAULT_BOB);

    listener.credentialChanged(BETA, "bob", CredentialChangeListener.Cause.TOTP_RESET, AT);

    assertEquals(new JCustosVersion(1), versions.current(BETA_BOB));
    assertEquals(new JCustosVersion(0), versions.current(DEFAULT_BOB));
    assertInstanceOf(JCustosVersionStatus.Drifted.class, check.check(BETA_BOB, betaSnapshot),
        "the attacker's session of bob@beta ends");
    assertInstanceOf(JCustosVersionStatus.Current.class,
        check.check(DEFAULT_BOB, defaultSnapshot), "bob of the default tenant stays signed in");
  }

  @Test
  @DisplayName("the general token services revoke in the tenant of the change through their store")
  void tokensOfTheChangedTenant() {
    StoreBackedRememberMeService defaultRememberMe = rememberMe(TenantId.DEFAULT);
    StoreBackedRememberMeService betaRememberMe = rememberMe(BETA);
    TokenService defaultTokens = refreshTokens(TenantId.DEFAULT);
    TokenService betaTokens = refreshTokens(BETA);
    String betaCookie = betaRememberMe.issue(BOB, Duration.ofDays(1)).plainToken();
    String defaultCookie = defaultRememberMe.issue(BOB, Duration.ofDays(1)).plainToken();
    TokenService.TokenPair betaPair = betaTokens.issue(BOB);
    TokenService.TokenPair defaultPair = defaultTokens.issue(BOB);
    RevokingCredentialChangeListener listener = RevokingCredentialChangeListener.builder()
        .versionStore(versions).rememberMe(defaultRememberMe).refreshTokens(defaultTokens)
        .failClosed().build();

    listener.credentialChanged(BETA, "bob", CredentialChangeListener.Cause.SECURITY_KEYS_RESET,
        AT);

    assertTrue(betaRememberMe.validate(betaCookie).isEmpty(), "bob@beta's cookie is revoked");
    assertTrue(betaTokens.rotate(betaPair.refreshToken()).isEmpty(),
        "bob@beta's refresh token is revoked");
    assertTrue(defaultRememberMe.validate(defaultCookie).isPresent(),
        "bob of the default tenant keeps his cookie");
    assertTrue(defaultTokens.rotate(defaultPair.refreshToken()).isPresent(),
        "bob of the default tenant keeps his refresh token");
    assertEquals(0L, listener.emptyRevocationCount());
  }

  @Test
  @DisplayName("services registered per tenant are used for their tenant")
  void servicesPerTenant() {
    StoreBackedRememberMeService betaRememberMe = new StoreBackedRememberMeService(
        new InMemoryRememberMeTokenStore(), new Sha256TokenHasher(), BETA, kit.clock,
        tokenSource());
    TokenService betaTokens = new TokenService(new InMemoryRefreshTokenStore(),
        new Sha256TokenHasher(), kit.audit, BETA, kit.clock, tokenSource(),
        Duration.ofMinutes(15), Duration.ofDays(30));
    String cookie = betaRememberMe.issue(BOB, Duration.ofDays(1)).plainToken();
    TokenService.TokenPair pair = betaTokens.issue(BOB);
    RevokingCredentialChangeListener listener = RevokingCredentialChangeListener.builder()
        .versionStore(versions).rememberMe(rememberMe(TenantId.DEFAULT))
        .refreshTokens(refreshTokens(TenantId.DEFAULT))
        .rememberMe(BETA, betaRememberMe).refreshTokens(BETA, betaTokens).failClosed().build();

    listener.credentialChanged(BETA, "bob", CredentialChangeListener.Cause.TOTP_RESET, AT);

    assertTrue(betaRememberMe.validate(cookie).isEmpty());
    assertTrue(betaTokens.rotate(pair.refreshToken()).isEmpty());
  }

  @Test
  @DisplayName("fail closed: no service for the tenant of the change is a failed step")
  void noServiceForTheTenant_failsClosed() {
    RevokingCredentialChangeListener listener = RevokingCredentialChangeListener.builder()
        .versionStore(versions).refreshTokens(BETA, refreshTokens(BETA)).failClosed().build();

    IllegalStateException reported = assertThrows(IllegalStateException.class,
        () -> listener.credentialChanged(GAMMA, "bob",
            CredentialChangeListener.Cause.SECURITY_KEYS_RESET, AT));

    assertTrue(reported.getMessage().contains(RevokingCredentialChangeListener.REFRESH_TOKEN_STEP),
        reported.getMessage());
    assertEquals(new JCustosVersion(1), versions.current(new JCustosVersionKey(GAMMA, BOB)),
        "the version is still raised");
    assertTrue(stderr.toString(StandardCharsets.UTF_8).contains("has no service for tenant"));
  }

  @Test
  @DisplayName("without fail-closed the missing service is logged, the listener returns")
  void noServiceForTheTenant_lenient() {
    RevokingCredentialChangeListener listener = RevokingCredentialChangeListener.builder()
        .versionStore(versions).rememberMe(BETA, rememberMe(BETA)).build();

    assertDoesNotThrow(() -> listener.credentialChanged(GAMMA, "bob",
        CredentialChangeListener.Cause.TOTP_RESET, AT));
    assertTrue(stderr.toString(StandardCharsets.UTF_8)
        .contains("step remember-me has no service for tenant"));
  }

  @Test
  @DisplayName("a change without a tenant keeps its behaviour: builder tenant, services' own tenant")
  void callWithoutTenant_unchanged() {
    StoreBackedRememberMeService defaultRememberMe = rememberMe(TenantId.DEFAULT);
    String cookie = defaultRememberMe.issue(BOB, Duration.ofDays(1)).plainToken();
    RevokingCredentialChangeListener listener = RevokingCredentialChangeListener.builder()
        .versionStore(versions).rememberMe(defaultRememberMe).tenant(BETA).build();

    listener.credentialChanged("bob", CredentialChangeListener.Cause.PASSWORD_RESET, AT);

    assertEquals(new JCustosVersion(1), versions.current(BETA_BOB), "builder tenant");
    assertEquals(new JCustosVersion(0), versions.current(DEFAULT_BOB));
    assertTrue(defaultRememberMe.validate(cookie).isEmpty(),
        "the general service revokes in its own tenant, as before");
  }

  @Test
  @DisplayName("the tenant-aware subject resolver sees the tenant of the change")
  void subjectResolverSeesTheTenant() {
    List<String> seen = new ArrayList<>();
    RevokingCredentialChangeListener listener = RevokingCredentialChangeListener.builder()
        .versionStore(versions)
        .subjectResolver((TenantId tenant, String username) -> {
          seen.add(tenant.value() + "/" + username);
          return SubjectId.of(username + "-id");
        }).build();

    listener.credentialChanged(BETA, "bob", CredentialChangeListener.Cause.TOTP_RESET, AT);
    listener.credentialChanged("bob", CredentialChangeListener.Cause.PASSWORD_RESET, AT);

    assertEquals(List.of("beta/bob", TenantId.DEFAULT.value() + "/bob"), seen);
    assertEquals(new JCustosVersion(1),
        versions.current(new JCustosVersionKey(BETA, SubjectId.of("bob-id"))));
  }

  @Test
  @DisplayName("a listener with only the method without a tenant still receives the change and is "
      + "warned about once")
  void foreignListener_receivesTheChange_warnsOnce() {
    List<String> changes = new ArrayList<>();
    CredentialChangeListener foreign = (username, cause, at) -> changes.add(username + "/" + cause);

    foreign.credentialChanged(BETA, "bob", CredentialChangeListener.Cause.TOTP_RESET, AT);
    foreign.credentialChanged(GAMMA, "bob", CredentialChangeListener.Cause.SECURITY_KEY_REMOVED,
        AT);

    assertEquals(List.of("bob/TOTP_RESET", "bob/SECURITY_KEY_REMOVED"), changes);
    assertTrue(TenantIgnoredWarning.warned(foreign.getClass()));
    String log = stderr.toString(StandardCharsets.UTF_8);
    assertEquals(1, log.split(TenantIgnoredWarning.CODE, -1).length - 1,
        "the warning appears exactly once: " + log);
    assertTrue(log.contains("WARN"), log);
    assertFalse(log.contains("bob"), "no user data in the warning: " + log);
  }

  @Test
  @DisplayName("the default tenant raises no warning for a listener without a tenant")
  void foreignListener_defaultTenant_noWarning() {
    List<String> changes = new ArrayList<>();
    CredentialChangeListener foreign = (username, cause, at) -> changes.add(username);

    foreign.credentialChanged(TenantId.DEFAULT, "bob", CredentialChangeListener.Cause.TOTP_RESET,
        AT);

    assertEquals(List.of("bob"), changes);
    assertFalse(TenantIgnoredWarning.warned(foreign.getClass()));
  }

  @Test
  @DisplayName("noop answers both methods without effect and without a warning")
  void noop_isSilent() {
    CredentialChangeListener noop = CredentialChangeListener.noop();

    noop.credentialChanged(BETA, "bob", CredentialChangeListener.Cause.TOTP_RESET, AT);
    noop.credentialChanged("bob", CredentialChangeListener.Cause.TOTP_RESET, AT);

    assertSame(noop, CredentialChangeListener.noop());
    assertFalse(stderr.toString(StandardCharsets.UTF_8).contains(TenantIgnoredWarning.CODE));
  }

  @Test
  @DisplayName("composite passes the tenant on to every participant and reports a failure")
  void composite_passesTheTenant() {
    RevokingCredentialChangeListener revoking = RevokingCredentialChangeListener.builder()
        .versionStore(versions).build();
    List<String> seen = new ArrayList<>();
    CredentialChangeListener recording = new CredentialChangeListener() {
      @Override
      public void credentialChanged(String username, Cause cause, Instant at) {
        seen.add("-/" + username);
      }

      @Override
      public void credentialChanged(TenantId tenant, String username, Cause cause, Instant at) {
        seen.add(tenant.value() + "/" + username);
      }
    };
    CredentialChangeListener failing = new CredentialChangeListener() {
      @Override
      public void credentialChanged(String username, Cause cause, Instant at) {
        throw new IllegalStateException("down");
      }

      @Override
      public void credentialChanged(TenantId tenant, String username, Cause cause, Instant at) {
        throw new IllegalStateException("down in " + tenant.value());
      }
    };
    CredentialChangeListener composite =
        CredentialChangeListener.composite(failing, revoking, recording);

    IllegalStateException reported = assertThrows(IllegalStateException.class,
        () -> composite.credentialChanged(BETA, "bob", CredentialChangeListener.Cause.TOTP_RESET,
            AT));

    assertEquals("down in beta", reported.getMessage());
    assertEquals(new JCustosVersion(1), versions.current(BETA_BOB),
        "the participants after the failing one still ran");
    assertEquals(List.of("beta/bob"), seen);

    assertThrows(IllegalStateException.class, () -> composite.credentialChanged("bob",
        CredentialChangeListener.Cause.PASSWORD_RESET, AT));
    assertEquals(List.of("beta/bob", "-/bob"), seen, "a change without a tenant stays one");
    assertEquals(new JCustosVersion(1), versions.current(DEFAULT_BOB));
  }
}
