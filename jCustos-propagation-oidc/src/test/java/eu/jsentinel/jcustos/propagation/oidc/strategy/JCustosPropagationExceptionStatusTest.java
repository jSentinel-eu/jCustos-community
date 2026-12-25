/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.propagation.oidc.strategy;

import com.svenruppert.dependencies.core.net.HttpStatus;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** ER40: the raw status stays an int; the typed view maps only codes HttpStatus knows. */
@DisplayName("ER40 — JCustosPropagationException keeps the raw status and offers a typed view")
class JCustosPropagationExceptionStatusTest {

  @Test
  @DisplayName("a known status maps to its HttpStatus constant")
  void knownStatusMaps() {
    var failure = new JCustosPropagationException(HttpStatus.BAD_GATEWAY.code(), "token endpoint");
    assertEquals(502, failure.httpStatus());
    assertEquals(Optional.of(HttpStatus.BAD_GATEWAY), failure.knownStatus());
  }

  @Test
  @DisplayName("a non-standard code is kept as sent and has no typed view")
  void unknownStatusIsKept() {
    var failure = new JCustosPropagationException(599, "token endpoint");
    assertEquals(599, failure.httpStatus());
    assertEquals(Optional.empty(), failure.knownStatus());
  }

  @Test
  @DisplayName("a failure before any response (0) has no typed view")
  void preCallHasNoStatus() {
    var failure = new JCustosPropagationException(0, "no response", new IllegalStateException("x"));
    assertEquals(0, failure.httpStatus());
    assertEquals(Optional.empty(), failure.knownStatus());
  }
}
