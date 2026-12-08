package eu.jsentinel.jcustos.dx.bootstrap;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB41 guard: every setter of {@link OAuth2Bootstrap} and {@link OidcBootstrap} must be listed
 * here as wired or not wired. A new setter without an entry fails the test, so nobody adds a
 * builder method that silently records a value no flow reads.
 *
 * <p>While {@code dx/oauth2-recorded-not-wired} and {@code dx/oidc-recorded-not-wired} are
 * reported, no shipped jCustos module consumes the recorded state, so every setter is
 * {@link Wiring#NOT_WIRED}. Whoever wires a setter into a flow changes its entry, and the
 * bootstrap finding with it.
 */
@DisplayName("SB41: every .oauth2(...) / .oidc(...) setter is classified as wired or not wired")
class RelyingPartySetterWiringGuardTest {

  enum Wiring { WIRED, NOT_WIRED }

  private static final Map<String, Wiring> OAUTH2 = Map.ofEntries(
      Map.entry("clientId", Wiring.NOT_WIRED),
      Map.entry("clientAuthentication", Wiring.NOT_WIRED),
      Map.entry("authorizationEndpoint", Wiring.NOT_WIRED),
      Map.entry("tokenEndpoint", Wiring.NOT_WIRED),
      Map.entry("revocationEndpoint", Wiring.NOT_WIRED),
      Map.entry("introspectionEndpoint", Wiring.NOT_WIRED),
      Map.entry("deviceAuthorizationEndpoint", Wiring.NOT_WIRED),
      Map.entry("redirectUri", Wiring.NOT_WIRED),
      Map.entry("scope", Wiring.NOT_WIRED),
      Map.entry("pkceRequired", Wiring.NOT_WIRED),
      Map.entry("refreshTokenRotation", Wiring.NOT_WIRED),
      Map.entry("stateStore", Wiring.NOT_WIRED),
      Map.entry("stateTtl", Wiring.NOT_WIRED),
      Map.entry("refreshTokenFamilyStore", Wiring.NOT_WIRED),
      Map.entry("introspectionCacheTtl", Wiring.NOT_WIRED));

  private static final Map<String, Wiring> OIDC = Map.ofEntries(
      Map.entry("issuer", Wiring.NOT_WIRED),
      Map.entry("clientId", Wiring.NOT_WIRED),
      Map.entry("clientAuthentication", Wiring.NOT_WIRED),
      Map.entry("redirectUri", Wiring.NOT_WIRED),
      Map.entry("scope", Wiring.NOT_WIRED),
      Map.entry("requireNonce", Wiring.NOT_WIRED),
      Map.entry("maxAge", Wiring.NOT_WIRED),
      Map.entry("acrValues", Wiring.NOT_WIRED),
      Map.entry("userInfoEnabled", Wiring.NOT_WIRED),
      Map.entry("logoutEnabled", Wiring.NOT_WIRED),
      Map.entry("postLogoutRedirectUri", Wiring.NOT_WIRED),
      Map.entry("claimsMapper", Wiring.NOT_WIRED),
      Map.entry("rolesMapper", Wiring.NOT_WIRED),
      Map.entry("permissionsMapper", Wiring.NOT_WIRED),
      Map.entry("tenantMapper", Wiring.NOT_WIRED),
      Map.entry("discoveryClient", Wiring.NOT_WIRED),
      Map.entry("idTokenValidator", Wiring.NOT_WIRED),
      Map.entry("userInfoClient", Wiring.NOT_WIRED),
      Map.entry("vendor", Wiring.NOT_WIRED));

  @Test
  @DisplayName("OAuth2Bootstrap: the classified setters are exactly the declared ones")
  void oauth2SettersAreClassified() {
    assertEquals(new TreeSet<>(OAUTH2.keySet()), setters(OAuth2Bootstrap.class),
        "classify every OAuth2Bootstrap setter as WIRED or NOT_WIRED (SB41)");
  }

  @Test
  @DisplayName("OidcBootstrap: the classified setters are exactly the declared ones")
  void oidcSettersAreClassified() {
    assertEquals(new TreeSet<>(OIDC.keySet()), setters(OidcBootstrap.class),
        "classify every OidcBootstrap setter as WIRED or NOT_WIRED (SB41)");
  }

  @Test
  @DisplayName("while recorded-not-wired is reported, no setter may be classified as wired")
  void noSetterIsWiredWhileTheFindingIsReported() {
    assertTrue(OAUTH2.values().stream().allMatch(Wiring.NOT_WIRED::equals),
        "a WIRED .oauth2 setter needs dx/oauth2-recorded-not-wired revisited");
    assertTrue(OIDC.values().stream().allMatch(Wiring.NOT_WIRED::equals),
        "a WIRED .oidc setter needs dx/oidc-recorded-not-wired revisited");
  }

  private static Set<String> setters(Class<?> builder) {
    return Arrays.stream(builder.getDeclaredMethods())
        .filter(m -> !m.isSynthetic() && !Modifier.isStatic(m.getModifiers()))
        .filter(m -> m.getReturnType() == builder)
        .map(Method::getName)
        .collect(Collectors.toCollection(TreeSet::new));
  }
}
