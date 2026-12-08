package eu.jsentinel.jcustos.dx.bootstrap;

import eu.jsentinel.jcustos.dx.internal.AbstractJCustosBootstrap;
import eu.jsentinel.jcustos.net.EndpointSecurity;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.oidc.api.VendorProfile;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName(".oidc(...) sub-builder recording + STRICT validation (V00.78)")
class OidcBootstrapTest {

  static final class TestBootstrap extends AbstractJCustosBootstrap<TestBootstrap> {
    final List<RegisteredJCustosService> services = new ArrayList<>();

    List<JCustosBootstrapWarning> applyOidc() {
      List<JCustosBootstrapWarning> warnings = new ArrayList<>();
      applyOidcConfiguration(services, warnings);
      return warnings;
    }
  }

  private static boolean has(List<JCustosBootstrapWarning> w, String code, Severity sev) {
    return w.stream().anyMatch(x -> x.code().equals(code) && x.severity() == sev);
  }

  @Test
  @DisplayName("an empty .oidc(o -> {}) is silent")
  void emptyIsSilent() {
    assertTrue(new TestBootstrap().oidc(o -> { }).applyOidc().isEmpty());
  }

  @Test
  @DisplayName("loopback redirect URIs per RFC 8252: [::1] and 127.0.0.2 are accepted without -Djcustos.dev")
  void loopbackRedirectUrisFollowTheSharedLoopbackRule() {
    assertFalse(EndpointSecurity.devModeEnabled(), "the test must run without the dev flag");
    for (String accepted : List.of("http://[::1]:8080/cb", "http://127.0.0.2:8080/cb")) {
      List<JCustosBootstrapWarning> w = new TestBootstrap()
          .oidc(o -> o.issuer("https://idp").clientId("app").scope("openid")
              .redirectUri(URI.create(accepted)))
          .applyOidc();
      assertFalse(has(w, "oidc/redirect-uri-not-https", Severity.ERROR), accepted);
    }
    List<JCustosBootstrapWarning> w = new TestBootstrap()
        .oidc(o -> o.issuer("https://idp").clientId("app").scope("openid")
            .redirectUri(URI.create("http://127.0.0.1.example.com/cb")))
        .applyOidc();
    assertTrue(has(w, "oidc/redirect-uri-not-https", Severity.ERROR));
  }

  @Test
  @DisplayName("missing issuer is a STRICT error")
  void missingIssuer() {
    List<JCustosBootstrapWarning> w = new TestBootstrap()
        .oidc(o -> o.clientId("app").scope("openid")).applyOidc();
    assertTrue(has(w, "oidc/missing-issuer", Severity.ERROR));
  }

  @Test
  @DisplayName("missing client id is a STRICT error")
  void missingClientId() {
    List<JCustosBootstrapWarning> w = new TestBootstrap()
        .oidc(o -> o.issuer("https://idp").scope("openid")).applyOidc();
    assertTrue(has(w, "oidc/missing-client-id", Severity.ERROR));
  }

  @Test
  @DisplayName("a scope without openid is a STRICT error (spec violation)")
  void scopeWithoutOpenid() {
    List<JCustosBootstrapWarning> w = new TestBootstrap()
        .oidc(o -> o.issuer("https://idp").clientId("app").scope("profile")).applyOidc();
    assertTrue(has(w, "oidc/scope-without-openid", Severity.ERROR));
  }

  @Test
  @DisplayName("a non-https, non-loopback redirect URI is a STRICT error")
  void redirectUriNotHttps() {
    List<JCustosBootstrapWarning> w = new TestBootstrap()
        .oidc(o -> o.issuer("https://idp").clientId("app").scope("openid")
            .redirectUri(URI.create("http://app.example/cb"))).applyOidc();
    assertTrue(has(w, "oidc/redirect-uri-not-https", Severity.ERROR));
  }

  @Test
  @DisplayName("logoutEnabled without a post-logout redirect URI is a STRICT error")
  void logoutWithoutPostLogoutRedirect() {
    List<JCustosBootstrapWarning> w = new TestBootstrap()
        .oidc(o -> o.issuer("https://idp").clientId("app").scope("openid")
            .logoutEnabled(true)).applyOidc();
    assertTrue(has(w, "oidc/logout-without-post-logout-redirect-uri", Severity.ERROR));
  }

  @Test
  @DisplayName("SB41: a complete configuration is reported as recorded-not-wired, not listed as a service")
  void completeConfiguration() {
    TestBootstrap b = new TestBootstrap();
    List<JCustosBootstrapWarning> w = b
        .oidc(o -> o.issuer("https://idp.example/realm").clientId("app")
            .redirectUri(URI.create("https://app.example/callback"))
            .scope("openid", "profile", "email")
            .logoutEnabled(true).postLogoutRedirectUri(URI.create("https://app.example/")))
        .applyOidc();
    assertFalse(w.stream().anyMatch(x -> x.severity() == Severity.ERROR));
    assertTrue(has(w, NOT_WIRED, Severity.WARNING), w.toString());
    assertTrue(b.services.isEmpty(), "OidcState must not read as a registered service");
  }

  private static final String NOT_WIRED = "dx/oidc-recorded-not-wired";

  private static TestBootstrap complete(JCustosBootstrapMode mode) {
    return new TestBootstrap().mode(mode)
        .oidc(o -> o.issuer("https://idp.example/realm").clientId("rp").scope("openid")
            .redirectUri(URI.create("https://app.example/cb")));
  }

  @Test
  @DisplayName("SB41: recorded-not-wired is an ERROR in STRICT and a WARNING in every other mode")
  void recordedNotWiredSeverityFollowsTheMode() {
    assertTrue(has(complete(JCustosBootstrapMode.STRICT).applyOidc(), NOT_WIRED, Severity.ERROR));
    for (JCustosBootstrapMode mode : List.of(JCustosBootstrapMode.PRODUCTION,
        JCustosBootstrapMode.DEVELOPMENT, JCustosBootstrapMode.COMMUNITY_DEFAULTS)) {
      assertTrue(has(complete(mode).applyOidc(), NOT_WIRED, Severity.WARNING), mode.name());
    }
  }

  @Test
  @DisplayName("SB41: recorded-not-wired is reported after a failed validation too")
  void recordedNotWiredAlsoAfterAFailedValidation() {
    List<JCustosBootstrapWarning> w = new TestBootstrap()
        .oidc(o -> o.clientId("app").scope("openid")).applyOidc();
    assertTrue(has(w, "oidc/missing-issuer", Severity.ERROR));
    assertTrue(has(w, NOT_WIRED, Severity.WARNING));
  }

  @Test
  @DisplayName("SB41: a block that only sets a flag or a vendor profile is validated, not skipped")
  void flagOnlyBlocksAreValidated() {
    assertTrue(has(new TestBootstrap().oidc(o -> o.requireNonce(false)).applyOidc(),
        "oidc/missing-issuer", Severity.ERROR));
    assertTrue(has(new TestBootstrap().oidc(o -> o.maxAge(Duration.ofMinutes(5))).applyOidc(),
        "oidc/missing-issuer", Severity.ERROR));
    assertTrue(has(new TestBootstrap().oidc(o -> o.acrValues("mfa")).applyOidc(),
        "oidc/missing-issuer", Severity.ERROR));
    VendorProfile emptyProfile = new VendorProfile() {
      @Override
      public String id() {
        return "empty";
      }
    };
    assertTrue(has(new TestBootstrap().oidc(o -> o.vendor(emptyProfile)).applyOidc(),
        "oidc/missing-issuer", Severity.ERROR));
  }

  @Test
  @DisplayName("SB41: a plain-http issuer is oidc/issuer-not-https in STRICT and in DEVELOPMENT")
  void plainHttpIssuerIsAnError() {
    assertFalse(EndpointSecurity.devModeEnabled(), "the test must run without the dev flag");
    for (JCustosBootstrapMode mode : List.of(JCustosBootstrapMode.STRICT,
        JCustosBootstrapMode.DEVELOPMENT)) {
      for (String issuer : List.of("http://idp.example/realm", "http://localhost:8180/realm",
          "https:///realm", "idp.example/realm")) {
        List<JCustosBootstrapWarning> w = new TestBootstrap().mode(mode)
            .oidc(o -> o.issuer(issuer).clientId("rp").scope("openid")).applyOidc();
        assertTrue(has(w, "oidc/issuer-not-https", Severity.ERROR), mode + " " + issuer);
      }
    }
    List<JCustosBootstrapWarning> invalid = new TestBootstrap()
        .oidc(o -> o.issuer("https://idp example/realm").clientId("rp").scope("openid"))
        .applyOidc();
    assertTrue(has(invalid, "oidc/issuer-not-https", Severity.ERROR), invalid.toString());
  }

  @Test
  @DisplayName("SB41: a loopback http issuer with -Djcustos.dev=true is INFO in DEVELOPMENT, ERROR in PRODUCTION")
  void loopbackIssuerWithDevFlag() {
    System.setProperty(EndpointSecurity.DEV_MODE_PROPERTY, "true");
    try {
      List<JCustosBootstrapWarning> dev = new TestBootstrap().mode(JCustosBootstrapMode.DEVELOPMENT)
          .oidc(o -> o.issuer("http://localhost:8180/realm").clientId("rp").scope("openid"))
          .applyOidc();
      assertTrue(has(dev, "oidc/issuer-not-https", Severity.INFO), dev.toString());
      List<JCustosBootstrapWarning> prod = new TestBootstrap().mode(JCustosBootstrapMode.PRODUCTION)
          .oidc(o -> o.issuer("http://localhost:8180/realm").clientId("rp").scope("openid"))
          .applyOidc();
      assertTrue(has(prod, "oidc/issuer-not-https", Severity.ERROR), prod.toString());
    } finally {
      System.clearProperty(EndpointSecurity.DEV_MODE_PROPERTY);
    }
  }

  @Test
  @DisplayName("SB41: the nonce gate stays and says it judges the recorded value")
  void nonceGateNamesTheRecordedValue() {
    List<JCustosBootstrapWarning> w = new TestBootstrap().mode(JCustosBootstrapMode.STRICT)
        .oidc(o -> o.issuer("https://idp.example/realm").clientId("rp").scope("openid")
            .requireNonce(false))
        .applyOidc();
    JCustosBootstrapWarning gate = w.stream().filter(x -> x.code().equals("oidc/nonce-disabled"))
        .findFirst().orElseThrow();
    assertTrue(gate.severity() == Severity.ERROR);
    assertTrue(gate.message().contains("recorded value"), gate.message());
  }
}
