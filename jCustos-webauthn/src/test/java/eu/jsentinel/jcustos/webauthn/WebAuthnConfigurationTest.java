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
package eu.jsentinel.jcustos.webauthn;

import eu.jsentinel.jcustos.net.EndpointSecurity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.time.Duration;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** S1 — the relying-party configuration refuses what would weaken the origin binding (6.1). */
@DisplayName("S1 — WebAuthnConfiguration")
class WebAuthnConfigurationTest {

  @Test
  @DisplayName("defaults of Architecture 6.5 and canonical origins")
  void defaultsAndCanonicalOrigins() {
    WebAuthnConfiguration configuration = WebAuthnConfiguration.builder("jsentinel.eu", "jCustos")
        .origin("https://publication.jsentinel.eu:443/")
        .origin("https://JSENTINEL.eu")
        .origin("https://office.jsentinel.eu:8443")
        .build();
    assertEquals(Set.of("https://publication.jsentinel.eu", "https://jsentinel.eu", "https://office.jsentinel.eu:8443"),
        configuration.origins());
    assertEquals(Duration.ofMinutes(2), configuration.challengeTtl());
    assertEquals(10_000, configuration.maxPendingCeremonies());
    assertEquals(8, configuration.maxPendingPerBinding());
    assertEquals(4_000, configuration.maxPendingPasswordlessCeremonies());
    assertEquals(WebAuthnConfiguration.DEFAULT_MAX_PENDING_PASSWORDLESS_CEREMONIES,
        configuration.maxPendingPasswordlessCeremonies());
    assertEquals(6_000, configuration.maxPendingAccountCeremonies());
    assertTrue(configuration.attestationTrustAnchors().isEmpty());
  }

  @Test
  @DisplayName("WA-CAP: the passwordless budget is derived from the total or set, and leaves room for both")
  void passwordlessBudget() {
    WebAuthnConfiguration.Builder builder =
        WebAuthnConfiguration.builder("example.com", "x").origin("https://example.com");
    WebAuthnConfiguration derived = builder.capacity(16, 8).build();
    assertEquals(6, derived.maxPendingPasswordlessCeremonies(), "40 percent of the total");
    assertEquals(10, derived.maxPendingAccountCeremonies());
    WebAuthnConfiguration small = builder.capacity(3, 2).build();
    assertEquals(1, small.maxPendingPasswordlessCeremonies());
    assertEquals(2, small.maxPendingAccountCeremonies());
    WebAuthnConfiguration set = builder.capacity(16, 8).passwordlessCapacity(4).build();
    assertEquals(4, set.maxPendingPasswordlessCeremonies());
    assertEquals(12, set.maxPendingAccountCeremonies());
    assertTrue(set.toString().contains("maxPendingPasswordlessCeremonies=4"));

    for (int invalid : new int[] {0, -1, 16, 17}) {
      IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
          () -> WebAuthnConfiguration.builder("example.com", "x").origin("https://example.com")
              .capacity(16, 8).passwordlessCapacity(invalid).build(), String.valueOf(invalid));
      assertTrue(refused.getMessage().startsWith("webauthn/invalid-capacity"),
          refused.getMessage());
    }
    IllegalArgumentException single = assertThrows(IllegalArgumentException.class,
        () -> WebAuthnConfiguration.builder("example.com", "x").origin("https://example.com")
            .capacity(1, 1).build(), "two budgets need a total of at least 2");
    assertTrue(single.getMessage().startsWith("webauthn/invalid-capacity"), single.getMessage());
  }

  @Test
  @DisplayName("RF10: allowsOrigin compares scheme, host and port after the canonicalisation of the configured origins")
  void allowsOrigin() {
    WebAuthnConfiguration configuration = WebAuthnConfiguration.builder("example.com", "Example")
        .origin("https://example.com")
        .origin("https://office.example.com:8443")
        .build();
    for (String named : Set.of("https://example.com", "https://Example.com:443/",
        "HTTPS://EXAMPLE.COM", "https://example.com/", " https://example.com ",
        "https://office.example.com:8443", "https://OFFICE.example.com:8443/")) {
      assertTrue(configuration.allowsOrigin(named), named);
    }
    for (String other : Set.of("https://example.com:8443", "http://example.com",
        "http://example.com:443", "https://login.example.com", "https://office.example.com",
        "https://example.com/login", "https://example.com?x=1", "https://example.com#x",
        "https://user@example.com", "ftp://example.com", "example.com", "https://example.com.",
        "https://exa mple.com", "")) {
      assertFalse(configuration.allowsOrigin(other), other);
    }
    assertFalse(configuration.allowsOrigin(null));
  }

  @Test
  @DisplayName("SC052: configuredOrigin names the canonical configured origin, or fails")
  void configuredOrigin() {
    WebAuthnConfiguration configuration = WebAuthnConfiguration.builder("example.com", "Example")
        .origin("https://example.com")
        .origin("https://office.example.com:8443")
        .build();
    assertEquals("https://example.com",
        configuration.configuredOrigin("https://Example.com:443/").getOrThrow());
    assertEquals("https://example.com",
        configuration.configuredOrigin("https://example.com").getOrThrow());
    assertEquals("https://office.example.com:8443",
        configuration.configuredOrigin("https://OFFICE.example.com:8443/").getOrThrow());
    for (String other : Set.of("https://example.com:8443", "https://login.example.com",
        "https://example.com/login", "ftp://example.com", "example.com", "")) {
      assertFalse(configuration.configuredOrigin(other).isSuccess(), other);
    }
    assertFalse(configuration.configuredOrigin(null).isSuccess());
  }

  @Test
  @DisplayName("plain HTTP only to localhost and only in development mode (EndpointSecurity)")
  void localhost() {
    assertThrows(IllegalArgumentException.class, () -> WebAuthnConfiguration.builder("localhost", "dev")
        .origin("http://localhost:8080").build(), "without -Djcustos.dev=true");
    assertEquals(Set.of("https://localhost:8443"), WebAuthnConfiguration.builder("localhost", "dev")
        .origin("https://localhost:8443").build().origins());
    System.setProperty(EndpointSecurity.DEV_MODE_PROPERTY, "true");
    try {
      WebAuthnConfiguration configuration = WebAuthnConfiguration.builder("localhost", "dev")
          .origin("http://localhost:8080").origin("http://localhost:80").build();
      assertEquals(Set.of("http://localhost:8080", "http://localhost"), configuration.origins());
      IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
          () -> WebAuthnConfiguration.builder("example.com", "x").origin("http://example.com").build());
      assertTrue(refused.getMessage().startsWith("webauthn/insecure-origin:"), refused.getMessage());
    } finally {
      System.clearProperty(EndpointSecurity.DEV_MODE_PROPERTY);
    }
  }

  @ParameterizedTest(name = "{0} with origin {1} -> {2}")
  @CsvSource({
      "publication.jsentinel.eu, http://publication.jsentinel.eu, webauthn/insecure-origin",
      "publication.jsentinel.eu, https://office.jsentinel.eu, webauthn/rp-id-origin-mismatch",
      "publication.jsentinel.eu, https://evilpublication.jsentinel.eu, webauthn/rp-id-origin-mismatch",
      "publication.jsentinel.eu, https://publication.jsentinel.eu.evil.test, webauthn/rp-id-origin-mismatch",
      "publication.jsentinel.eu, https://publication.jsentinel.eu/login, webauthn/invalid-origin",
      "publication.jsentinel.eu, https://publication.jsentinel.eu?x=1, webauthn/invalid-origin",
      "publication.jsentinel.eu, https://user@publication.jsentinel.eu, webauthn/invalid-origin",
      "publication.jsentinel.eu, publication.jsentinel.eu, webauthn/invalid-origin",
      "publication.jsentinel.eu, ftp://publication.jsentinel.eu, webauthn/insecure-origin",
      "https://publication.jsentinel.eu, https://publication.jsentinel.eu, webauthn/invalid-rp-id",
      "publication.jsentinel.eu:443, https://publication.jsentinel.eu, webauthn/invalid-rp-id",
      "Publication.jsentinel.eu, https://publication.jsentinel.eu, webauthn/invalid-rp-id",
      "127.0.0.1, https://127.0.0.1, webauthn/invalid-rp-id"
  })
  void refused(String rpId, String origin, String code) {
    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
        () -> WebAuthnConfiguration.builder(rpId, "RP").origin(origin).build());
    assertTrue(refused.getMessage().startsWith(code + ":"), refused.getMessage());
  }

  @Test
  @DisplayName("no origin, no name, out-of-range TTL and capacity are refused")
  void incomplete() {
    assertThrows(IllegalArgumentException.class, () -> WebAuthnConfiguration.builder("example.com", "x").build());
    assertThrows(IllegalArgumentException.class,
        () -> WebAuthnConfiguration.builder("example.com", " ").origin("https://example.com").build());
    assertThrows(IllegalArgumentException.class, () -> WebAuthnConfiguration.builder("example.com", "x")
        .origin("https://example.com").challengeTtl(Duration.ZERO).build());
    assertThrows(IllegalArgumentException.class, () -> WebAuthnConfiguration.builder("example.com", "x")
        .origin("https://example.com").challengeTtl(Duration.ofMinutes(11)).build());
    assertThrows(IllegalArgumentException.class, () -> WebAuthnConfiguration.builder("example.com", "x")
        .origin("https://example.com").capacity(2, 3).build());
    assertThrows(IllegalArgumentException.class, () -> WebAuthnConfiguration.builder("example.com", "x")
        .origin("https://example.com").capacity(0, 0).build());
  }
}
