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
package eu.jsentinel.jcustos.jwt.impl;

/*-
 * #%L
 * jCustos JWT — standardized JWT validation
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 * 
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 * 
 * https://joinup.ec.europa.eu/software/page/eupl
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */

import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.dx.diagnostics.DiagnosticReportBuilder;
import eu.jsentinel.jcustos.dx.diagnostics.ServiceWarning;
import eu.jsentinel.jcustos.jwt.diagnostics.JwtDiagnosticContributor;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC076 (CWE-427): how the form-{@code POST} resolves the {@link eu.jsentinel.jcustos.jwt.api.JwtSigner}
 * that receives the client's private key for {@code private_key_jwt}.
 *
 * <p>The resolution remembers a positive result for the life of its class loader, so every case
 * loads {@code jCustos-core} afresh through its own {@link URLClassLoader} (parent: the platform
 * loader) and calls it by reflection; other tests in this JVM cannot influence the outcome.
 *
 * <p>No mocks: the real {@code OAuth2FormPost}, the real {@link NimbusJwtSigner}, a second real
 * signer ({@link CountingJwtSigner}), a JDK {@link HttpServer} on loopback and a freshly generated
 * RSA key.
 */
@DisplayName("JwtSigners - exactly one provider, no remembered failure (SC076)")
class JwtSignerResolutionTest {

  private static final String SPI = "eu.jsentinel.jcustos.jwt.api.JwtSigner";
  private static final String MISSING_PROVIDER = "eu.example.jcustos.MissingJwtSigner";

  private final List<String> assertionsSeen = new CopyOnWriteArrayList<>();
  private HttpServer server;
  private URI endpoint;
  private KeyPair keyPair;
  private final List<URLClassLoader> loaders = new ArrayList<>();

  @BeforeEach
  void start() throws Exception {
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/token", exchange -> {
      try (exchange) {
        String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        for (String pair : body.split("&")) {
          if (pair.startsWith("client_assertion=")) {
            assertionsSeen.add(URLDecoder.decode(pair.substring("client_assertion=".length()),
                StandardCharsets.UTF_8));
          }
        }
        byte[] answer = "{}".getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", MediaType.APPLICATION_JSON.mime());
        exchange.sendResponseHeaders(HttpStatus.OK.code(), answer.length);
        exchange.getResponseBody().write(answer);
      }
    });
    server.start();
    endpoint = URI.create("http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort() + "/token");
    KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(2048);
    keyPair = generator.generateKeyPair();
  }

  @AfterEach
  void stop() throws IOException {
    server.stop(0);
    for (URLClassLoader loader : loaders) {
      loader.close();
    }
  }

  @Test
  @DisplayName("two visible providers: oauth2/jwt-signer-ambiguous naming both, no key handed over, no request")
  void twoProviders_areRefused() throws Exception {
    URLClassLoader loader = isolated(entry -> true, serviceDir(CountingJwtSigner.class.getName()));

    Throwable failure = postFailure(loader, loader);

    IllegalStateException refused = assertInstanceOf(IllegalStateException.class, failure);
    assertTrue(refused.getMessage().startsWith("oauth2/jwt-signer-ambiguous"), refused.getMessage());
    assertTrue(refused.getMessage().contains(NimbusJwtSigner.class.getName()), refused.getMessage());
    assertTrue(refused.getMessage().contains(CountingJwtSigner.class.getName()), refused.getMessage());
    assertTrue(refused.getMessage().contains("Register exactly one implementation"),
        refused.getMessage());
    assertEquals(0, signCalls(loader), "no provider was handed the private key");
    assertTrue(assertionsSeen.isEmpty(), "no request reached the token endpoint");
  }

  @Test
  @DisplayName("a first call on a thread that cannot see jCustos-jwt does not disable private_key_jwt")
  void missingProvider_isNotRemembered() throws Exception {
    URLClassLoader core = isolated(entry -> !isJwtModule(entry));
    URLClassLoader withJwt = new URLClassLoader(classPath(JwtSignerResolutionTest::isJwtModule), core);
    loaders.add(withJwt);

    IllegalStateException first = assertInstanceOf(IllegalStateException.class,
        postFailure(core, core));
    assertTrue(first.getMessage().startsWith("oauth2/no-jwt-signer"), first.getMessage());

    Object second = post(core, withJwt);
    assertEquals(Boolean.TRUE, second.getClass().getMethod("isSuccess").invoke(second));
    assertEquals(1, assertionsSeen.size());
    String[] jws = assertionsSeen.getFirst().split("\\.");
    String header = new String(Base64.getUrlDecoder().decode(jws[0]), StandardCharsets.UTF_8);
    assertTrue(header.contains("\"alg\":\"RS256\""), header);
    Signature verifier = Signature.getInstance("SHA256withRSA");
    verifier.initVerify(keyPair.getPublic());
    verifier.update((jws[0] + "." + jws[1]).getBytes(StandardCharsets.US_ASCII));
    assertTrue(verifier.verify(Base64.getUrlDecoder().decode(jws[2])),
        "the assertion is signed with the client key");
  }

  @Test
  @DisplayName("a registration that cannot be loaded: oauth2/jwt-signer-unloadable on every call, no linkage error")
  void brokenRegistration_isReportedEachTime() throws Exception {
    URLClassLoader loader = isolated(entry -> !isJwtModule(entry), serviceDir(MISSING_PROVIDER));

    for (int call = 1; call <= 2; call++) {
      Throwable failure = postFailure(loader, loader);
      IllegalStateException refused = assertInstanceOf(IllegalStateException.class, failure,
          "call " + call + ": " + failure);
      assertTrue(refused.getMessage().startsWith("oauth2/jwt-signer-unloadable"),
          refused.getMessage());
      assertTrue(refused.getMessage().contains(MISSING_PROVIDER), refused.getMessage());
    }
    assertTrue(assertionsSeen.isEmpty());
  }

  @Test
  @DisplayName("exactly one provider: the assertion is signed and the provider remembered")
  void oneProvider_signs() throws Exception {
    URLClassLoader loader = isolated(entry -> true);

    for (int call = 1; call <= 2; call++) {
      Object result = post(loader, loader);
      assertEquals(Boolean.TRUE, result.getClass().getMethod("isSuccess").invoke(result));
    }
    assertEquals(2, assertionsSeen.size());
  }

  @Test
  @DisplayName("diagnostics: two visible providers are reported as oauth2/jwt-signer-ambiguous, one is not")
  void diagnosticsReportTwoProviders() throws Exception {
    assertTrue(signerWarnings(Thread.currentThread().getContextClassLoader()).isEmpty(),
        "only NimbusJwtSigner is visible");

    URLClassLoader withSecond = new URLClassLoader(
        new URL[]{serviceDir(CountingJwtSigner.class.getName())},
        JwtSignerResolutionTest.class.getClassLoader());
    loaders.add(withSecond);
    List<ServiceWarning> warnings = signerWarnings(withSecond);

    assertEquals(1, warnings.size(), warnings.toString());
    assertTrue(warnings.getFirst().message().contains(NimbusJwtSigner.class.getName()));
    assertTrue(warnings.getFirst().message().contains(CountingJwtSigner.class.getName()));
  }

  @Test
  @DisplayName("the diagnostic reports the very code the core producer throws (no drift between the two literals)")
  void diagnosticCodeMatchesProducerCode() throws Exception {
    URLClassLoader loader = isolated(entry -> true, serviceDir(CountingJwtSigner.class.getName()));
    String producerMessage = assertInstanceOf(IllegalStateException.class,
        postFailure(loader, loader)).getMessage();
    int colon = producerMessage.indexOf(':');
    assertTrue(colon > 0, producerMessage);
    String producerCode = producerMessage.substring(0, colon);

    URLClassLoader withSecond = new URLClassLoader(
        new URL[]{serviceDir(CountingJwtSigner.class.getName())},
        JwtSignerResolutionTest.class.getClassLoader());
    loaders.add(withSecond);
    List<ServiceWarning> all = allWarnings(withSecond);

    assertEquals(1, all.stream().filter(w -> w.code().equals(producerCode)).count(),
        "JwtSigners throws " + producerCode + ", the diagnostic reported " + all);
  }

  /** The signer findings of {@link JwtDiagnosticContributor} with {@code contextLoader}. */
  private static List<ServiceWarning> signerWarnings(ClassLoader contextLoader) {
    return allWarnings(contextLoader).stream()
        .filter(w -> w.code().equals("oauth2/jwt-signer-ambiguous")).toList();
  }

  /** Every warning of {@link JwtDiagnosticContributor} with {@code contextLoader}. */
  private static List<ServiceWarning> allWarnings(ClassLoader contextLoader) {
    List<ServiceWarning> warnings = new ArrayList<>();
    DiagnosticReportBuilder builder = (DiagnosticReportBuilder) Proxy.newProxyInstance(
        DiagnosticReportBuilder.class.getClassLoader(), new Class<?>[]{DiagnosticReportBuilder.class},
        (proxy, method, args) -> {
          if (args != null && args.length == 1 && args[0] instanceof ServiceWarning warning) {
            warnings.add(warning);
          }
          return proxy;
        });
    Thread thread = Thread.currentThread();
    ClassLoader previous = thread.getContextClassLoader();
    thread.setContextClassLoader(contextLoader);
    try {
      new JwtDiagnosticContributor().contribute(builder);
    } finally {
      thread.setContextClassLoader(previous);
    }
    return warnings;
  }

  // -- helpers ------------------------------------------------------------------------------

  private static boolean isJwtModule(URL entry) {
    String path = entry.getPath();
    return path.contains("/jCustos-jwt/target/classes") || path.contains("/jCustos-jwt-")
        || path.contains("nimbus-jose-jwt");
  }

  /** The test class path without this module's test classes, filtered, plus {@code extra}. */
  private URLClassLoader isolated(Predicate<URL> keep, URL... extra) throws IOException {
    List<URL> urls = new ArrayList<>(List.of(classPath(keep)));
    if (extra.length > 0) {
      // the counting signer lives in this module's test classes
      urls.add(Path.of(testClassesDir()).toUri().toURL());
      urls.addAll(List.of(extra));
    }
    URLClassLoader loader = new URLClassLoader(urls.toArray(URL[]::new),
        ClassLoader.getPlatformClassLoader());
    loaders.add(loader);
    return loader;
  }

  private static URL[] classPath(Predicate<URL> keep) throws IOException {
    List<URL> urls = new ArrayList<>();
    String testClasses = testClassesDir();
    for (String entry : System.getProperty("java.class.path").split(File.pathSeparator)) {
      if (entry.isBlank() || Path.of(entry).toAbsolutePath().toString().equals(testClasses)) {
        continue;
      }
      URL url = Path.of(entry).toUri().toURL();
      if (keep.test(url)) {
        urls.add(url);
      }
    }
    return urls.toArray(URL[]::new);
  }

  private static String testClassesDir() {
    try {
      return Path.of(CountingJwtSigner.class.getProtectionDomain().getCodeSource().getLocation()
          .toURI()).toAbsolutePath().toString();
    } catch (java.net.URISyntaxException e) {
      throw new IllegalStateException(e);
    }
  }

  private static URL serviceDir(String providerClass) throws IOException {
    Path dir = Files.createTempDirectory("sc076-services");
    Path file = dir.resolve("META-INF/services/" + SPI);
    Files.createDirectories(file.getParent());
    Files.writeString(file, providerClass + "\n", StandardCharsets.UTF_8);
    return dir.toUri().toURL();
  }

  private Throwable postFailure(ClassLoader core, ClassLoader contextLoader) throws Exception {
    try {
      Object result = post(core, contextLoader);
      throw new AssertionError("expected a failure, got " + result);
    } catch (InvocationTargetException e) {
      return e.getCause();
    }
  }

  /** {@code OAuth2FormPost.post(...)} with private_key_jwt, loaded by {@code core}. */
  private Object post(ClassLoader core, ClassLoader contextLoader) throws Exception {
    Class<?> algorithm = Class.forName("eu.jsentinel.jcustos.jwt.api.JwsAlgorithm", true, core);
    Class<?> signingKey = Class.forName("eu.jsentinel.jcustos.jwt.api.JwtSigningKey", true, core);
    Class<?> auth = Class.forName("eu.jsentinel.jcustos.oauth2.api.ClientAuthentication", true, core);
    Class<?> privateKeyJwt = Class.forName(
        "eu.jsentinel.jcustos.oauth2.api.ClientAuthentication$PrivateKeyJwt", true, core);
    Class<?> formPost = Class.forName("eu.jsentinel.jcustos.oauth2.http.OAuth2FormPost", true, core);
    Object rs256 = algorithm.getMethod("valueOf", String.class).invoke(null, "RS256");
    Object key = signingKey.getMethod("of", PrivateKey.class, algorithm, String.class)
        .invoke(null, keyPair.getPrivate(), rs256, "kid-sc076");
    Object clientAuth = privateKeyJwt.getConstructor(String.class, signingKey, Duration.class)
        .newInstance("rp", key, Duration.ofMinutes(1));
    Thread thread = Thread.currentThread();
    ClassLoader previous = thread.getContextClassLoader();
    thread.setContextClassLoader(contextLoader);
    try {
      return formPost.getMethod("post", HttpClient.class, URI.class, Map.class, auth)
          .invoke(null, HttpClient.newHttpClient(), endpoint,
              Map.of("grant_type", "client_credentials"), clientAuth);
    } finally {
      thread.setContextClassLoader(previous);
    }
  }

  private static int signCalls(ClassLoader loader) throws Exception {
    Class<?> counting = Class.forName(CountingJwtSigner.class.getName(), true, loader);
    return ((java.util.concurrent.atomic.AtomicInteger) counting.getField("SIGN_CALLS").get(null))
        .get();
  }
}
