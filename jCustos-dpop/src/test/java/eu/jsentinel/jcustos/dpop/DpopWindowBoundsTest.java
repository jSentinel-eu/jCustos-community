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
package eu.jsentinel.jcustos.dpop;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import eu.jsentinel.jcustos.dpop.DpopValidationError.ProofExpired;
import eu.jsentinel.jcustos.jwt.api.JoseLimits;
import eu.jsentinel.jcustos.replay.impl.InMemoryJtiStore;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * SL184 (CWE-613, CWE-1284): the freshness window of {@link NimbusDpopProofValidator} is bounded
 * by {@link JoseLimits#MAX_DPOP_PROOF_AGE} and {@link JoseLimits#MAX_DPOP_FUTURE_SKEW}; a window
 * of days kept every captured proof acceptable for days. No mocks: real EC keys, the real
 * {@link DpopProofGenerator} and the real {@link InMemoryJtiStore}, a fixed clock.
 */
@DisplayName("DPoP freshness window — bounded proof age and future skew (SL184)")
class DpopWindowBoundsTest {

  private static final URI RESOURCE = URI.create("https://api.example.com/resource");
  private static final Instant T0 = Instant.parse("2026-12-26T12:00:00Z");

  private final AtomicReference<Instant> now = new AtomicReference<>(T0);
  private final InMemoryJtiStore store = new InMemoryJtiStore(1000, now::get);

  private NimbusDpopProofValidator validator(Duration maxAge, Duration maxFutureSkew) {
    return new NimbusDpopProofValidator(Set.of("ES256"), store, now::get, maxAge, maxFutureSkew);
  }

  @Test
  @DisplayName("a proof age or future skew outside the bounds is refused at construction")
  void windowOutsideTheBoundsIsRefused() {
    for (Duration maxAge : List.of(Duration.ofSeconds(-60), Duration.ZERO, Duration.ofDays(10),
        JoseLimits.MAX_DPOP_PROOF_AGE.plusSeconds(1))) {
      assertThrows(IllegalArgumentException.class, () -> validator(maxAge, Duration.ofSeconds(5)),
          "maxAge " + maxAge);
    }
    for (Duration skew : List.of(Duration.ofSeconds(-1), Duration.ofDays(1),
        JoseLimits.MAX_DPOP_FUTURE_SKEW.plusSeconds(1))) {
      assertThrows(IllegalArgumentException.class, () -> validator(Duration.ofSeconds(60), skew),
          "maxFutureSkew " + skew);
    }
    assertDoesNotThrow(() -> validator(JoseLimits.MAX_DPOP_PROOF_AGE, JoseLimits.MAX_DPOP_FUTURE_SKEW));
    assertDoesNotThrow(() -> validator(Duration.ofSeconds(60), Duration.ZERO));
    assertDoesNotThrow(() -> new NimbusDpopProofValidator(Set.of("ES256"), store, now::get));
  }

  @Test
  @DisplayName("with 60 s / 5 s a proof issued 66 s ago is expired, one issued 30 s ago is accepted")
  void defaultWindowJudgesProofAge() throws Exception {
    ECKey key = new ECKeyGenerator(Curve.P_256).generate();
    NimbusDpopProofValidator validator = validator(Duration.ofSeconds(60), Duration.ofSeconds(5));

    String old = proofIssuedAt(key, T0.minusSeconds(66));
    String fresh = proofIssuedAt(key, T0.minusSeconds(30));

    assertInstanceOf(ProofExpired.class,
        validator.validate(DpopValidationRequest.of(old, "GET", RESOURCE)).fold(ok -> null, e -> e));
    assertTrue(validator.validate(DpopValidationRequest.of(fresh, "GET", RESOURCE)).isSuccess());
  }

  private String proofIssuedAt(ECKey key, Instant issuedAt) {
    return new DpopProofGenerator(() -> issuedAt, () -> UUID.randomUUID().toString())
        .generate(key, "GET", RESOURCE, Optional.empty());
  }
}
