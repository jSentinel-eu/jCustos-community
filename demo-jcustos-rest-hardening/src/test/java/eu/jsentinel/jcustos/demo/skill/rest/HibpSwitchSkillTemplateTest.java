package eu.jsentinel.jcustos.demo.skill.rest;

import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordResult;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL088 (CWE-684, CWE-201): the slot {@code HIBP_ENABLED} of the three hardening skills is a
 * switch in the code, not a comment. Until 00.87.00 the templates built the HaveIBeenPwned
 * checker whatever the slot said: a rendering with the documented default {@code false} either
 * failed to compile without {@code jCustos-credentials-hibp} or queried the API anyway.
 *
 * <p>The templates of this source tree are rendered and compiled with the JDK's compiler. The
 * {@code false} rendering is compiled and run against this module's class path without
 * {@code jCustos-credentials-hibp}; a JDK {@link HttpServer} on loopback stands in for the HIBP
 * range API and counts the queries. No mocks.
 */
@DisplayName("SL088 - the HIBP_ENABLED slot of the hardening skills switches the online check")
class HibpSwitchSkillTemplateTest {

  private static final String PACKAGE = "probe.sl088";
  private static final String SERVICES = PACKAGE + ".security.services";
  private static final String HIBP_MODULE = "credentials-hibp";
  private static final String HIBP_CHECKER =
      "eu.jsentinel.jcustos.credential.compromised.hibp.HaveIBeenPwnedCompromisedPasswordChecker";
  private static final String ENDPOINT_PROPERTY = "jcustos.demo.hibpEndpoint";
  private static final String DEV_PROPERTY = "jcustos.dev";
  private static final String STRONG = "Correct-Horse-Battery-88";

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"jcustos-rest-hardening", "jcustos-vaadin-hardening",
      "jcustos-standalone-hardening"})
  @DisplayName("false: compiles without jCustos-credentials-hibp, keeps the local list and sends no query")
  void disabled_compilesWithoutTheModuleAndStaysOffline(String skill, @TempDir Path work)
      throws Exception {
    List<URL> classPath = classPathWithoutHibp();
    Path classes = compile(work, skill, "false", List.of("PasswordPreflight"),
        classPathString(classPath));
    try (RangeApi api = RangeApi.listing(STRONG);
         URLClassLoader loader = isolatedLoader(classes, classPath)) {
      assertThrows(ClassNotFoundException.class, () -> loader.loadClass(HIBP_CHECKER),
          "premise: the HIBP module is not on the class path of this rendering");
      System.setProperty(ENDPOINT_PROPERTY, api.endpoint().toString());
      Class<?> preflight = loader.loadClass(SERVICES + ".PasswordPreflight");
      Method isAcceptable = preflight.getMethod("isAcceptable", String.class);

      assertEquals(true, isAcceptable.invoke(null, STRONG),
          "the API lists this password, but the online check is off");
      assertEquals(false, isAcceptable.invoke(null, "password"),
          "the local list stays on with the online check off");
      assertEquals(0, api.queries(), "no query reached the range API");
    } finally {
      System.clearProperty(ENDPOINT_PROPERTY);
    }
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"jcustos-rest-hardening", "jcustos-vaadin-hardening",
      "jcustos-standalone-hardening"})
  @DisplayName("true without HibpPreflight: the class refuses to load instead of dropping the check")
  void enabledWithoutTheLayer_refusesToLoad(String skill, @TempDir Path work) throws Exception {
    List<URL> classPath = classPathWithoutHibp();
    Path classes = compile(work, skill, "true", List.of("PasswordPreflight"),
        classPathString(classPath));
    try (URLClassLoader loader = isolatedLoader(classes, classPath)) {
      Method isAcceptable = loader.loadClass(SERVICES + ".PasswordPreflight")
          .getMethod("isAcceptable", String.class);
      // the first call initialises the class, which refuses
      ExceptionInInitializerError init = assertThrows(ExceptionInInitializerError.class,
          () -> isAcceptable.invoke(null, STRONG));
      IllegalStateException cause = assertInstanceOf(IllegalStateException.class, init.getCause());
      assertTrue(cause.getMessage().startsWith("hibp/preflight-layer-missing"),
          cause.getMessage());
    }
  }

  @Test
  @DisplayName("true (Vaadin): one range query per check, and a listed password is refused")
  void enabled_vaadin_queriesTheRangeApi(@TempDir Path work) throws Exception {
    List<URL> classPath = fullClassPath();
    Path classes = compile(work, "jcustos-vaadin-hardening", "true",
        List.of("PasswordPreflight", "HibpPreflight"), classPathString(classPath));
    String previousDev = System.setProperty(DEV_PROPERTY, "true");
    try (RangeApi api = RangeApi.listing(STRONG);
         URLClassLoader loader = childLoader(classes)) {
      System.setProperty(ENDPOINT_PROPERTY, api.endpoint().toString());
      Method isAcceptable = loader.loadClass(SERVICES + ".PasswordPreflight")
          .getMethod("isAcceptable", String.class);

      assertEquals(false, isAcceptable.invoke(null, STRONG), "the API lists the password");
      assertEquals(1, api.queries(), "exactly one range query");
    } finally {
      System.clearProperty(ENDPOINT_PROPERTY);
      restore(previousDev);
    }
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"jcustos-rest-hardening", "jcustos-standalone-hardening"})
  @DisplayName("true (REST, standalone): the class loads and HibpPreflight queries the range API")
  void enabled_restAndStandalone_loadTheLayer(String skill, @TempDir Path work) throws Exception {
    List<URL> classPath = fullClassPath();
    Path classes = compile(work, skill, "true", List.of("PasswordPreflight", "HibpPreflight"),
        classPathString(classPath));
    String previousDev = System.setProperty(DEV_PROPERTY, "true");
    try (RangeApi api = RangeApi.listing(STRONG);
         URLClassLoader loader = childLoader(classes)) {
      Method isAcceptable = loader.loadClass(SERVICES + ".PasswordPreflight")
          .getMethod("isAcceptable", String.class);
      assertEquals(false, isAcceptable.invoke(null, "password"),
          "the class loads with the layer present and the local list answers first");
      assertEquals(0, api.queries(), "a locally listed password never reaches the network");

      var constructor = loader.loadClass(SERVICES + ".HibpPreflight").getDeclaredConstructor();
      constructor.setAccessible(true);
      @SuppressWarnings("unchecked")
      Function<URI, CompromisedPasswordChecker> layer =
          (Function<URI, CompromisedPasswordChecker>) constructor.newInstance();
      CompromisedPasswordResult verdict =
          layer.apply(api.endpoint()).check(SecretValue.ofString(STRONG));
      assertInstanceOf(CompromisedPasswordResult.Pwned.class, verdict);
      assertEquals(1, api.queries(), "exactly one range query");
    } finally {
      restore(previousDev);
    }
  }

  @Test
  @DisplayName("pom-snippet.xml.tmpl carries jCustos-crypto-bc only; the HIBP module is pom-snippet-hibp.xml.tmpl")
  void pomSnippets_areSplit() throws IOException {
    for (String skill : List.of("jcustos-rest-hardening", "jcustos-vaadin-hardening",
        "jcustos-standalone-hardening")) {
      Path references = skillsDirectory().resolve(skill).resolve("references");
      String base = Files.readString(references.resolve("pom-snippet.xml.tmpl"));
      String hibp = Files.readString(references.resolve("pom-snippet-hibp.xml.tmpl"));
      assertTrue(base.contains("<artifactId>jCustos-crypto-bc</artifactId>"), skill);
      assertFalse(base.contains("<artifactId>jCustos-credentials-hibp</artifactId>"),
          skill + ": until 00.87.00 the HIBP module was in the snippet every rendering merges");
      assertTrue(hibp.contains("<artifactId>jCustos-credentials-hibp</artifactId>"), skill);
      String preflight = Files.readString(references.resolve("PasswordPreflight.java.tmpl"));
      assertFalse(preflight.contains(".hibp."), skill
          + ": PasswordPreflight must not name a type of jCustos-credentials-hibp");
      assertTrue(preflight.contains("static final boolean HIBP_ENABLED = {{HIBP_ENABLED}};"),
          skill);
    }
  }

  // ── helpers ────────────────────────────────────────────────────

  private static Path compile(Path work, String skill, String hibpEnabled, List<String> names,
                              String classPath) throws IOException {
    JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
    assertNotNull(compiler, "the tests run on a JDK with the java.compiler module");
    Path sources = Files.createDirectories(work.resolve("src")
        .resolve(SERVICES.replace('.', '/')));
    Path classes = Files.createDirectories(work.resolve("classes"));
    List<String> arguments = new ArrayList<>(List.of("-proc:none", "-classpath", classPath,
        "-d", classes.toString()));
    for (String name : names) {
      Path source = sources.resolve(name + ".java");
      Files.writeString(source, Files.readString(skillsDirectory().resolve(skill)
              .resolve("references").resolve(name + ".java.tmpl"))
          .replace("{{BASE_PACKAGE}}", PACKAGE)
          .replace("{{HIBP_ENABLED}}", hibpEnabled));
      arguments.add(source.toString());
    }
    ByteArrayOutputStream diagnostics = new ByteArrayOutputStream();
    int exit = compiler.run(null, diagnostics, diagnostics, arguments.toArray(String[]::new));
    assertEquals(0, exit, skill + " (HIBP_ENABLED=" + hibpEnabled + "): "
        + diagnostics.toString(StandardCharsets.UTF_8));
    return classes;
  }

  /** The compiled rendering over the given class path, with no class of this module's loader. */
  private static URLClassLoader isolatedLoader(Path classes, List<URL> classPath)
      throws IOException {
    List<URL> urls = new ArrayList<>();
    urls.add(classes.toUri().toURL());
    urls.addAll(classPath);
    return new URLClassLoader(urls.toArray(URL[]::new), ClassLoader.getPlatformClassLoader());
  }

  /** The compiled rendering over this module's own class loader (the HIBP module included). */
  private static URLClassLoader childLoader(Path classes) throws IOException {
    return new URLClassLoader(new URL[]{classes.toUri().toURL()},
        HibpSwitchSkillTemplateTest.class.getClassLoader());
  }

  private static List<URL> fullClassPath() throws IOException {
    List<URL> urls = new ArrayList<>();
    for (String entry : System.getProperty("java.class.path").split(File.pathSeparator)) {
      if (!entry.isBlank()) {
        urls.add(Path.of(entry).toUri().toURL());
      }
    }
    return urls;
  }

  private static List<URL> classPathWithoutHibp() throws IOException {
    List<URL> urls = new ArrayList<>();
    for (URL url : fullClassPath()) {
      if (!url.toString().contains(HIBP_MODULE)) {
        urls.add(url);
      }
    }
    return urls;
  }

  private static String classPathString(List<URL> urls) {
    List<String> entries = new ArrayList<>();
    for (URL url : urls) {
      entries.add(Path.of(URI.create(url.toString())).toString());
    }
    return String.join(File.pathSeparator, entries);
  }

  private static void restore(String previousDev) {
    if (previousDev == null) {
      System.clearProperty(DEV_PROPERTY);
    } else {
      System.setProperty(DEV_PROPERTY, previousDev);
    }
  }

  /**
   * The skill sources of the repository: the module's tests run in the module directory. Outside
   * a checkout of the repository the test is skipped.
   */
  private static Path skillsDirectory() {
    Path skills = Path.of("docs", "skills", "claude");
    for (Path dir = Path.of("").toAbsolutePath(); dir != null; dir = dir.getParent()) {
      if (Files.isDirectory(dir.resolve(skills))) {
        return dir.resolve(skills);
      }
    }
    return Assumptions.abort("the skill sources are not part of this source tree: " + skills);
  }

  /** A HIBP range API on loopback that lists the given passwords and counts its queries. */
  private static final class RangeApi implements AutoCloseable {

    private static final int PADDING_ENTRIES = 900;

    private final HttpServer server;
    private final AtomicInteger queries = new AtomicInteger();

    private RangeApi(HttpServer server) {
      this.server = server;
    }

    static RangeApi listing(String breached) throws IOException {
      String hash = sha1Hex(breached);
      HttpServer server =
          HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
      RangeApi api = new RangeApi(server);
      server.createContext("/range/", exchange -> {
        api.queries.incrementAndGet();
        String prefix = exchange.getRequestURI().getPath().substring("/range/".length())
            .toUpperCase(Locale.ROOT);
        StringBuilder body = new StringBuilder();
        for (int i = 0; i < PADDING_ENTRIES; i++) {
          body.append(String.format(Locale.ROOT, "F0%033X", i)).append(":0\r\n");
        }
        if (hash.startsWith(prefix)) {
          body.append(hash.substring(5)).append(":4711\r\n");
        }
        byte[] bytes = body.toString().getBytes(StandardCharsets.US_ASCII);
        exchange.sendResponseHeaders(HttpStatus.OK.code(), bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
          out.write(bytes);
        }
      });
      server.start();
      return api;
    }

    URI endpoint() {
      return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/range/");
    }

    int queries() {
      return queries.get();
    }

    @Override
    public void close() {
      server.stop(0);
    }

    private static String sha1Hex(String value) {
      try {
        byte[] digest = MessageDigest.getInstance("SHA-1")
            .digest(value.getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(digest).toUpperCase(Locale.ROOT);
      } catch (NoSuchAlgorithmException e) {
        throw new IllegalStateException(e);
      }
    }
  }
}
