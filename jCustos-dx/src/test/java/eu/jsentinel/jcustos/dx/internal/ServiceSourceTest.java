/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.dx.internal;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER47: the source values of {@code JCustosRuntime.services()} are the literals of 00.86.00,
 * byte for byte, now taken from one enumeration.
 */
@DisplayName("ER47 - ServiceSource: the registration sources keep their strings")
class ServiceSourceTest {

  /** The value, and the separator of the detail ({@code null} for a source without one). */
  private record Golden(String value, String separator) {
  }

  private static final Map<ServiceSource, Golden> GOLDEN = new LinkedHashMap<>();

  static {
    GOLDEN.put(ServiceSource.EXPLICIT, new Golden("bootstrap-explicit", null));
    GOLDEN.put(ServiceSource.DEFAULT, new Golden("bootstrap-default", null));
    GOLDEN.put(ServiceSource.COMPOSED, new Golden("bootstrap-composed", null));
    GOLDEN.put(ServiceSource.SPI_DEFAULT, new Golden("spi-default", null));
    GOLDEN.put(ServiceSource.SPI_REGISTERED, new Golden("spi-registered", null));
    GOLDEN.put(ServiceSource.PRE_SET, new Golden("pre-set", null));
    GOLDEN.put(ServiceSource.DEFAULT_STRATEGY, new Golden("bootstrap-default-strategy", null));
    GOLDEN.put(ServiceSource.STRATEGY, new Golden("bootstrap-strategy", ":"));
    GOLDEN.put(ServiceSource.JWKS, new Golden("bootstrap-jwks", null));
    GOLDEN.put(ServiceSource.SECURITY_KEYS, new Golden("bootstrap-security-keys", null));
    GOLDEN.put(ServiceSource.DENY_BY_DEFAULT, new Golden("bootstrap-deny-by-default", "="));
    // SL124 (00.87.00): new sources, one entry per policy and resolver of .policies(...)
    GOLDEN.put(ServiceSource.POLICY, new Golden("bootstrap-policy", ":"));
    GOLDEN.put(ServiceSource.RESOURCE_RESOLVER, new Golden("bootstrap-resolver", ":"));
    GOLDEN.put(ServiceSource.ORIGIN_GUARD, new Golden("bootstrap-origin-guard", null));
    GOLDEN.put(ServiceSource.SESSION_REVOCATION, new Golden("bootstrap-session-revocation", null));
    GOLDEN.put(ServiceSource.CORS, new Golden("bootstrap-cors", null));
    GOLDEN.put(ServiceSource.CORS_REFUSED_CREDENTIALED_WILDCARD,
        new Golden("bootstrap-cors-refused-credentialed-wildcard", null));
    GOLDEN.put(ServiceSource.OPENAPI_METADATA, new Golden("bootstrap-openapi-metadata", null));
    GOLDEN.put(ServiceSource.LOGIN_ROUTE, new Golden("bootstrap-login-route", "="));
    GOLDEN.put(ServiceSource.ACTIVATED, new Golden("bootstrap-activated", null));
    GOLDEN.put(ServiceSource.ERROR_VIEW, new Golden("bootstrap-error-view", null));
    GOLDEN.put(ServiceSource.AFTER_LOGIN, new Golden("bootstrap-after-login", "="));
    GOLDEN.put(ServiceSource.PASSWORD_RESET, new Golden("bootstrap-password-reset", "="));
    GOLDEN.put(ServiceSource.THREAD_PROPAGATION, new Golden("bootstrap-thread-propagation", "="));
    GOLDEN.put(ServiceSource.INTERACTIVE_LOGIN, new Golden("bootstrap-interactive-login", null));
  }

  @Test
  @DisplayName("every source has its golden value, and no two sources share one")
  void valuesAreUnchangedAndUnique() {
    assertEquals(Set.of(ServiceSource.values()), GOLDEN.keySet());
    Set<String> seen = new HashSet<>();
    for (ServiceSource source : ServiceSource.values()) {
      assertEquals(GOLDEN.get(source).value(), source.value(), source.name());
      assertTrue(seen.add(source.value()), "duplicate value " + source.value());
    }
  }

  @Test
  @DisplayName("a detail follows the separator of its source; a source without one refuses it")
  void detailsFollowTheSeparator() {
    for (ServiceSource source : ServiceSource.values()) {
      String separator = GOLDEN.get(source).separator();
      assertEquals(separator != null, source.takesDetail(), source.name());
      if (separator == null) {
        assertThrows(IllegalStateException.class, () -> source.value("x"), source.name());
      } else {
        assertEquals(source.value() + separator + "x", source.value("x"), source.name());
      }
    }
    assertEquals("bootstrap-strategy:audit", ServiceSource.STRATEGY.value("audit"));
    assertEquals("bootstrap-deny-by-default=true", ServiceSource.DENY_BY_DEFAULT.value(true));
    assertThrows(NullPointerException.class, () -> ServiceSource.LOGIN_ROUTE.value(null));
  }
}
