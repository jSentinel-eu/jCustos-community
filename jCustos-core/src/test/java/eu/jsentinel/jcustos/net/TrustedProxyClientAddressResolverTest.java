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
package eu.jsentinel.jcustos.net;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("TrustedProxyClientAddressResolver (JS-SEC-061)")
class TrustedProxyClientAddressResolverTest {

  private static final String PROXY = "127.0.0.1";
  private static final String CLIENT = "203.0.113.5";
  private static final String ATTACKER_CHOICE = "198.51.100.9";

  private final ClientAddressResolver loopbackProxy = ClientAddressResolver.trustedProxies(PROXY, "::1");

  private static ClientRequestView request(String peer, Map<String, String> headers) {
    return ClientRequestView.of(peer, headers);
  }

  @Test
  @DisplayName("untrusted peer: forged X-Forwarded-For and Forwarded do not change the address")
  void untrustedPeer_forgedHeadersIgnored() {
    Optional<String> resolved = loopbackProxy.resolve(request(CLIENT, Map.of(
        "X-Forwarded-For", ATTACKER_CHOICE,
        "Forwarded", "for=" + ATTACKER_CHOICE,
        "X-Real-IP", ATTACKER_CHOICE)));
    assertEquals(Optional.of(CLIENT), resolved);
  }

  @Test
  @DisplayName("trusted peer: the right-most X-Forwarded-For entry is the client")
  void trustedPeer_rightMostEntryWins() {
    Optional<String> resolved = loopbackProxy.resolve(request(PROXY, Map.of(
        "X-Forwarded-For", ATTACKER_CHOICE + ", " + CLIENT)));
    assertEquals(Optional.of(CLIENT), resolved, "the proxy appended the real client last");
  }

  @Test
  @DisplayName("trusted peer: a single X-Forwarded-For entry is the client")
  void trustedPeer_singleEntry() {
    assertEquals(Optional.of(CLIENT),
        loopbackProxy.resolve(request(PROXY, Map.of("x-forwarded-for", CLIENT))));
  }

  @Test
  @DisplayName("trusted peer: Forwarded and X-Real-IP are ignored even from a trusted proxy")
  void trustedPeer_otherHeadersIgnored() {
    Optional<String> resolved = loopbackProxy.resolve(request(PROXY, Map.of(
        "Forwarded", "for=" + ATTACKER_CHOICE,
        "X-Real-IP", ATTACKER_CHOICE,
        "X-Client-IP", ATTACKER_CHOICE)));
    assertEquals(Optional.of(PROXY), resolved, "without X-Forwarded-For the peer is the client");
  }

  @Test
  @DisplayName("trusted chain: hops inside the trusted set are skipped")
  void trustedChain_skipsTrustedHops() {
    ClientAddressResolver resolver = ClientAddressResolver.trustedProxies("10.0.0.0/8");
    Optional<String> resolved = resolver.resolve(request("10.0.0.1", Map.of(
        "X-Forwarded-For", CLIENT + ", 10.0.0.7")));
    assertEquals(Optional.of(CLIENT), resolved);
  }

  @Test
  @DisplayName("every hop trusted: the request originated inside the trusted set")
  void allHopsTrusted_returnsOrigin() {
    ClientAddressResolver resolver = ClientAddressResolver.trustedProxies("10.0.0.0/8");
    assertEquals(Optional.of("10.0.0.3"),
        resolver.resolve(request("10.0.0.1", Map.of("X-Forwarded-For", "10.0.0.3"))));
  }

  @Test
  @DisplayName("malformed entry appended by the proxy falls back to the peer")
  void malformedEntry_fallsBackToPeer() {
    assertEquals(Optional.of(PROXY),
        loopbackProxy.resolve(request(PROXY, Map.of("X-Forwarded-For", "unknown"))));
    assertEquals(Optional.of(PROXY),
        loopbackProxy.resolve(request(PROXY, Map.of("X-Forwarded-For", "evil.example"))));
  }

  @Test
  @DisplayName("port suffixes and IPv6 brackets are stripped, output is canonical")
  void portsAndBracketsStripped() {
    assertEquals(Optional.of(CLIENT),
        loopbackProxy.resolve(request(PROXY, Map.of("X-Forwarded-For", CLIENT + ":4711"))));
    assertEquals(Optional.of("2001:db8:0:0:0:0:0:1"),
        loopbackProxy.resolve(request(PROXY, Map.of("X-Forwarded-For", "[2001:DB8::1]:443"))));
    assertEquals(Optional.of(CLIENT),
        loopbackProxy.resolve(request("[::1]:50000", Map.of("X-Forwarded-For", CLIENT))));
  }

  @Test
  @DisplayName("IPv6 CIDR range trusts the proxy; IPv4-mapped peer matches its IPv4 range")
  void ipv6RangeAndMappedPeer() {
    ClientAddressResolver v6 = ClientAddressResolver.trustedProxies("fd00::/8");
    assertEquals(Optional.of(CLIENT),
        v6.resolve(request("fd12:3456::1", Map.of("X-Forwarded-For", CLIENT))));
    assertEquals(Optional.of(CLIENT),
        loopbackProxy.resolve(request("::ffff:127.0.0.1", Map.of("X-Forwarded-For", CLIENT))));
  }

  @Test
  @DisplayName("multi-valued header: entries of all X-Forwarded-For headers are read in wire order")
  void multiValuedHeader() {
    ClientRequestView view = ClientRequestView.of(PROXY, name ->
        "X-Forwarded-For".equalsIgnoreCase(name)
            ? List.of(ATTACKER_CHOICE, "192.0.2.10, " + CLIENT)
            : List.of());
    assertEquals(Optional.of(CLIENT), loopbackProxy.resolve(view));
  }

  /**
   * SB27 (CWE-348): the resolver is correct only behind proxies that append the address they saw
   * (nginx {@code $proxy_add_x_forwarded_for}) or replace the header. A proxy that passes the
   * client's header on unchanged (nginx without {@code proxy_set_header X-Forwarded-For}) hands
   * the client the choice of its address, and nothing in the request tells the resolver so. The
   * test pins both halves of that precondition, which the deployment guide and the Javadoc state.
   */
  @Test
  @DisplayName("SB27: an appending proxy yields the address it saw; a pass-through proxy yields the client's choice")
  void appendingVersusPassThroughProxy() {
    String forged = "203.0.113.77";
    String seenByProxy = "198.51.100.20";
    ClientRequestView appended = ClientRequestView.of(PROXY, name ->
        "X-Forwarded-For".equalsIgnoreCase(name) ? List.of(forged + ", " + seenByProxy) : List.of());
    assertEquals(Optional.of(seenByProxy), loopbackProxy.resolve(appended),
        "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for: the client's value is never reached");

    ClientRequestView passedThrough = ClientRequestView.of(PROXY, name ->
        "X-Forwarded-For".equalsIgnoreCase(name) ? List.of(forged) : List.of());
    assertEquals(Optional.of(forged), loopbackProxy.resolve(passedThrough),
        "no directive: the header is the client's own, and the resolver cannot tell");
  }

  @Test
  @DisplayName("blank or missing peer address resolves to empty")
  void noPeer_empty() {
    assertTrue(loopbackProxy.resolve(request(null, Map.of("X-Forwarded-For", CLIENT))).isEmpty());
    assertTrue(loopbackProxy.resolve(request("  ", Map.of())).isEmpty());
  }

  @Test
  @DisplayName("SP06: a hand-written view's peer is read through the Optional; a blank one is absent")
  void foreignView_peerThroughOptional() {
    ClientRequestView fromProxy = new ClientRequestView() {
      @Override
      public Optional<String> remoteAddress() {
        return Optional.of(PROXY);
      }

      @Override
      public List<String> headers(String name) {
        return "X-Forwarded-For".equalsIgnoreCase(name) ? List.of(CLIENT) : List.of();
      }
    };
    assertEquals(Optional.of(CLIENT), loopbackProxy.resolve(fromProxy));
    assertTrue(loopbackProxy.trustsPeer(fromProxy));

    ClientRequestView blankPeer = DefaultClientAddressResolverTest.viewWithPeer(Optional.of("  "));
    assertTrue(loopbackProxy.resolve(blankPeer).isEmpty());
    assertTrue(!loopbackProxy.trustsPeer(blankPeer));
  }

  @Test
  @DisplayName("configuration rejects empty sets, hostnames and bad prefixes")
  void configurationValidation() {
    assertThrows(IllegalArgumentException.class, () -> ClientAddressResolver.trustedProxies(List.of()));
    assertThrows(IllegalArgumentException.class, () -> ClientAddressResolver.trustedProxies("proxy.example"));
    assertThrows(IllegalArgumentException.class, () -> ClientAddressResolver.trustedProxies("10.0.0.0/33"));
    assertThrows(IllegalArgumentException.class, () -> ClientAddressResolver.trustedProxies("10.0.0.0/x"));
    assertThrows(NullPointerException.class, () -> ClientAddressResolver.trustedProxies((String) null));
  }

  @Test
  @DisplayName("factories return the expected implementations")
  void factories() {
    assertInstanceOf(TrustedProxyClientAddressResolver.class, ClientAddressResolver.trustedProxies(PROXY));
    assertInstanceOf(DefaultClientAddressResolver.class, ClientAddressResolver.remoteAddress());
  }

  @Test
  @DisplayName("R5: trustsPeer is true exactly for a configured proxy peer")
  void trustsPeerOnlyForConfiguredProxies() {
    assertTrue(loopbackProxy.trustsPeer(request(PROXY, Map.of())));
    assertTrue(loopbackProxy.trustsPeer(request("::1", Map.of())));
    assertTrue(!loopbackProxy.trustsPeer(request(CLIENT, Map.of(
        "X-Forwarded-For", PROXY))), "a header never makes the peer trusted");
    assertTrue(!loopbackProxy.trustsPeer(request(null, Map.of())));
    assertTrue(!loopbackProxy.trustsPeer(request("proxy.example.org", Map.of())),
        "a host name is never resolved, so it is never trusted");
  }
}
