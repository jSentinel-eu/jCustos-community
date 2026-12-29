/**
 * Copyright © 2018 Sven Ruppert (contact@sven-ruppert.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.net;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.List;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC176 (CWE-757): the clients of {@link Tls13HttpClients} enable TLS 1.3 only, where the JDK
 * default client also offers TLS 1.2. The handshake against a TLS 1.2-only peer is tested in
 * {@code jCustos-jwt} and {@code jCustos-oauth2} over real loopback HTTPS servers.
 */
@DisplayName("SC176 - Tls13HttpClients pins TLS 1.3")
class Tls13HttpClientsTest {

  @Test
  @DisplayName("tls13Parameters() names TLSv1.3 only and is a fresh instance each time")
  void parameters() {
    SSLParameters parameters = Tls13HttpClients.tls13Parameters();

    assertEquals(List.of(Tls13HttpClients.TLS_1_3), List.of(parameters.getProtocols()));
    parameters.setProtocols(new String[] {"TLSv1.2"});
    assertEquals(List.of(Tls13HttpClients.TLS_1_3), List.of(Tls13HttpClients.tls13Parameters().getProtocols()),
        "a caller that changes its copy changes no other");
    assertNotSame(parameters, Tls13HttpClients.tls13Parameters());
  }

  @Test
  @DisplayName("every factory method builds a client with TLSv1.3 as its only protocol")
  void clientsArePinned() throws Exception {
    SSLContext context = SSLContext.getInstance("TLSv1.3");
    context.init(null, null, null);

    for (HttpClient client : List.of(Tls13HttpClients.newClient(),
        Tls13HttpClients.newClient(Duration.ofSeconds(2)),
        Tls13HttpClients.newClient(context, Duration.ofSeconds(2)))) {
      assertEquals(List.of(Tls13HttpClients.TLS_1_3), List.of(client.sslParameters().getProtocols()));
    }
    HttpClient withContext = Tls13HttpClients.newClient(context, Duration.ofSeconds(2));
    assertSame(context, withContext.sslContext());
    assertEquals(Duration.ofSeconds(2), withContext.connectTimeout().orElseThrow());
    assertEquals(Tls13HttpClients.DEFAULT_CONNECT_TIMEOUT,
        Tls13HttpClients.newClient().connectTimeout().orElseThrow());
  }

  @Test
  @DisplayName("contrast: the JDK default client offers TLS 1.2 as well")
  void jdkDefaultOffersTls12() {
    assertTrue(List.of(HttpClient.newHttpClient().sslParameters().getProtocols()).contains("TLSv1.2"));
  }

  @Test
  @DisplayName("null arguments are refused")
  void nullsRefused() {
    assertThrows(NullPointerException.class, () -> Tls13HttpClients.newClient((Duration) null));
    assertThrows(NullPointerException.class, () -> Tls13HttpClients.newClient(null, Duration.ofSeconds(1)));
  }
}
