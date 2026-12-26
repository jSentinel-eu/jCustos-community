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
package eu.jsentinel.jcustos.credential.propagation;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * SL193 (CWE-613), hygiene: {@link PassThroughStrategy} does not forward an inbound token whose
 * known expiry has passed; a token without a known expiry, or one still valid, is forwarded as
 * before.
 */
@DisplayName("PassThroughStrategy — an expired inbound token is not forwarded (SL193)")
class PassThroughExpiryTest {

  private static final String TOKEN = "bearer-value";
  private static final HeaderValue FORWARDED = new HeaderValue(
      PassThroughStrategy.AUTHORIZATION_HEADER, PassThroughStrategy.BEARER_PREFIX + TOKEN);

  private static final OutboundCall CALL =
      new OutboundCall("ExpirySvc", "call", "", Map.of());

  private static BearerToken expiring(Instant at) {
    return new BearerToken(TOKEN, Optional.of(at), Optional.empty(), Optional.empty());
  }

  @Test
  @DisplayName("a token that expired a minute ago yields no header")
  void expiredTokenIsNotForwarded() {
    assertTrue(PassThroughStrategy.INSTANCE
        .resolve(CALL, Optional.of(expiring(Instant.now().minus(Duration.ofMinutes(1))))).isEmpty());
  }

  @Test
  @DisplayName("a token valid for another hour, and one without a known expiry, are forwarded")
  void validAndUnknownExpiryAreForwarded() {
    assertEquals(FORWARDED,
        PassThroughStrategy.INSTANCE
            .resolve(CALL, Optional.of(expiring(Instant.now().plus(Duration.ofHours(1))))).orElseThrow());
    assertEquals(FORWARDED,
        PassThroughStrategy.INSTANCE.resolve(CALL, Optional.of(new BearerToken(TOKEN))).orElseThrow());
  }
}
