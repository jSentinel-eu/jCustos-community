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
package eu.jsentinel.jcustos.demo.rest.cli;

import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.io.StringReader;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * SC005 sibling (00.87.00, CWE-549): without a console the demo CLI reads secrets visibly and
 * says so - on the prompt stream (standard error in the CLI), not on standard output, where a
 * redirection would hide the warning from the operator. A loopback JDK {@link HttpServer}
 * answers the bootstrap status; no mocks.
 */
@DisplayName("SC005 - the demo CLI warns about visible input on standard error")
class CliCommandLoopSecretPromptTest {

  private HttpServer server;

  @BeforeEach
  void start() throws IOException {
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext(DemoEndpoints.BOOTSTRAP_STATUS, exchange -> {
      byte[] body = "{\"bootstrapRequired\":true}".getBytes(StandardCharsets.UTF_8);
      exchange.getResponseHeaders().add("Content-Type", MediaType.APPLICATION_JSON.mime());
      exchange.sendResponseHeaders(HttpStatus.OK.code(), body.length);
      try (OutputStream out = exchange.getResponseBody()) {
        out.write(body);
      }
    });
    server.start();
  }

  @AfterEach
  void stop() {
    server.stop(0);
  }

  @Test
  @DisplayName("the visible-input warning goes to the prompt stream, not to standard output")
  void warningOnPromptStream() throws IOException {
    assumeTrue(System.console() == null, "only meaningful without a console, as under Maven");
    ByteArrayOutputStream outBytes = new ByteArrayOutputStream();
    ByteArrayOutputStream promptBytes = new ByteArrayOutputStream();
    String input = String.join("\n", "init-admin", "synthetic-token", "", "first", "second",
        "exit") + "\n";
    CliOperationClient client = new CliOperationClient(
        "http://127.0.0.1:" + server.getAddress().getPort());

    new CliCommandLoop(new BufferedReader(new StringReader(input)),
        new PrintStream(outBytes, true, StandardCharsets.UTF_8),
        new PrintStream(promptBytes, true, StandardCharsets.UTF_8), client).run();

    String out = outBytes.toString(StandardCharsets.UTF_8);
    String prompts = promptBytes.toString(StandardCharsets.UTF_8);
    assertTrue(prompts.contains("Bootstrap token (input will be visible)"), prompts);
    assertTrue(prompts.contains("New admin password (input will be visible)"), prompts);
    assertFalse(out.contains("input will be visible"), out);
    assertTrue(out.contains("passwords do not match"), out);
  }
}
