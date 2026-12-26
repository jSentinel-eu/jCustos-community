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
package eu.jsentinel.jcustos.demo.rest.server;

import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.NoopLoginAttemptPolicy;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptType;
import eu.jsentinel.jcustos.credential.abuse.AbuseDimension;
import eu.jsentinel.jcustos.credential.abuse.AbuseLimitsPolicy;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.demo.rest.shared.DemoJson;
import eu.jsentinel.jcustos.net.TrustedProxyClientAddressResolver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static com.svenruppert.dependencies.core.net.HttpStatus.TOO_MANY_REQUESTS;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * SL033 (CWE-799, CWE-307): the abuse detection of the demo login counts an IPv6 client for its
 * /64. A trusted loopback proxy forwards 200 sign-ins for 200 accounts, each from another source
 * address of {@code 2001:db8:0:1::/64}; the per-address block of
 * {@link AbuseLimitsPolicy#defaults()} for LOGIN stops them, where until 00.87.00 every address
 * had a budget of its own and all 200 reached the password check. The brute-force policy is
 * switched off ({@link NoopLoginAttemptPolicy}), so the abuse detection is the only address
 * limit. Real server on loopback, real {@link HttpClient}; no mocks.
 */
@DisplayName("SL033 - demo-rest login: one IPv6 /64 behind a trusted proxy shares one address budget")
class DemoLoginIpv6PrefixTest {

  private static final int ATTEMPTS = 200;
  private static final int ADDRESS_BLOCK_AT = AbuseLimitsPolicy.defaults()
      .limit(AbuseAttemptType.LOGIN, AbuseDimension.CLIENT_ADDRESS).orElseThrow().blockAt();

  private String previousProperty;

  @BeforeEach
  void resetGlobalState() {
    previousProperty = System.getProperty(DemoRestServer.TRUSTED_PROXIES_PROPERTY);
    JCustosServiceResolver.resetAll();
  }

  @AfterEach
  void restoreGlobalState() {
    if (previousProperty == null) {
      System.clearProperty(DemoRestServer.TRUSTED_PROXIES_PROPERTY);
    } else {
      System.setProperty(DemoRestServer.TRUSTED_PROXIES_PROPERTY, previousProperty);
    }
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("200 sign-ins for 200 accounts from rotating X-Forwarded-For addresses of one /64 are refused past the address block")
  void rotatingSourcesOfOneSlash64AreBlocked() throws Exception {
    System.setProperty(DemoRestServer.TRUSTED_PROXIES_PROPERTY, "127.0.0.1");
    DemoRestServer server = DemoRestServer.start(0, BootstrapConfiguration.disabled(),
        NoopLoginAttemptPolicy.INSTANCE, new InMemoryLoginAttemptPolicy(), true);
    List<Integer> statuses = new ArrayList<>();
    try (HttpClient http = HttpClient.newHttpClient()) {
      URI login = URI.create("http://127.0.0.1:" + server.port() + DemoEndpoints.LOGIN);
      for (int i = 0; i < ATTEMPTS; i++) {
        String json = DemoJson.encode(Map.of("username", "sprayed-" + i, "password", "Winter2026!"));
        HttpRequest request = HttpRequest.newBuilder(login)
            .header("Content-Type", MediaType.APPLICATION_JSON.mime())
            .header(TrustedProxyClientAddressResolver.X_FORWARDED_FOR,
                "2001:db8:0:1:" + Integer.toHexString(i + 1) + ":abcd:ef01:2345")
            .POST(HttpRequest.BodyPublishers.ofString(json))
            .build();
        statuses.add(http.send(request, HttpResponse.BodyHandlers.discarding()).statusCode());
      }
    } finally {
      server.stop();
    }

    long unauthorized = statuses.stream().filter(s -> s == UNAUTHORIZED.code()).count();
    long throttled = statuses.stream().filter(s -> s == TOO_MANY_REQUESTS.code()).count();
    assertEquals(ADDRESS_BLOCK_AT, unauthorized,
        "only the block threshold of the /64 reaches the password check: " + statuses);
    assertEquals(ATTEMPTS - ADDRESS_BLOCK_AT, throttled, "every other attempt is 429");
  }
}
