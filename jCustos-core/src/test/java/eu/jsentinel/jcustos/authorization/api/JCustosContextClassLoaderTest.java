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
package eu.jsentinel.jcustos.authorization.api;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.authorization.api.roles.NoopRoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptLimits;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.net.ClientAddressResolver;
import eu.jsentinel.jcustos.net.ClientRequestView;
import eu.jsentinel.jcustos.net.DefaultClientAddressResolver;
import eu.jsentinel.jcustos.net.TrustedProxyClientAddressResolver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.PrintStream;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.MalformedURLException;
import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL022 (CWE-665): {@code ServiceLoader.load(Class)} looks through the calling thread's context
 * class loader. A first lookup on a thread whose loader cannot see the registrations - the
 * platform loader of a common fork-join pool thread, for instance - used to cache the default for
 * good: the trusted-proxy client-address resolver, the role hierarchy and the login-attempt policy
 * registered by the application stayed replaced by their defaults, and the absence of the subject
 * id resolver was remembered. Real {@link URLClassLoader}s over a directory with
 * {@code META-INF/services} files, real threads with a set context class loader; no mocks.
 */
@DisplayName("SL022 - a lookup under a foreign context class loader does not cement the default")
class JCustosContextClassLoaderTest {

  private static final Pattern FALLBACK_WARNING =
      Pattern.compile("spi/fallback-under-foreign-loader: no LoginAttemptPolicy");

  @TempDir
  Path classPath;

  @Test
  @DisplayName("registrations only the application loader sees are found after a first lookup on a platform-loader thread")
  void registrationIsFoundAfterAFirstLookupUnderAForeignLoader() throws Exception {
    registerAll(classPath);
    JCustosContext context = JCustosContext.createIsolated();
    try (URLClassLoader application = new URLClassLoader(
        new URL[]{classPath.toUri().toURL()}, getClass().getClassLoader())) {

      // the first lookups run on a thread whose context class loader sees nothing
      onThread(ClassLoader.getPlatformClassLoader(), () -> {
        assertSame(DefaultClientAddressResolver.INSTANCE, context.clientAddressResolver());
        assertSame(NoopRoleHierarchy.INSTANCE, context.roleHierarchy());
        assertInstanceOf(InMemoryLoginAttemptPolicy.class, context.loginAttemptPolicy());
        assertTrue(context.findSubjectIdResolver().isEmpty());
        assertTrue(context.findClientAddressResolver().isEmpty());
        return null;
      });

      // a request thread of the application: the registrations replace the defaults
      onThread(application, () -> {
        assertInstanceOf(AppClientAddressResolver.class, context.clientAddressResolver(),
            "the trusted-proxy resolver must not stay replaced by the connection peer");
        assertInstanceOf(AppRoleHierarchy.class, context.roleHierarchy());
        assertInstanceOf(AppLoginAttemptPolicy.class, context.loginAttemptPolicy());
        assertTrue(context.findSubjectIdResolver().isPresent(),
            "the absence of the subject id resolver must not be remembered for good");
        assertTrue(context.findClientAddressResolver().isPresent());
        assertTrue(context.findRoleHierarchy().isPresent());
        assertTrue(context.findLoginAttemptPolicy().isPresent());
        return null;
      });

      // and they stay, whatever thread asks next
      onThread(ClassLoader.getPlatformClassLoader(), () -> {
        assertInstanceOf(AppClientAddressResolver.class, context.clientAddressResolver());
        assertInstanceOf(AppRoleHierarchy.class, context.roleHierarchy());
        assertInstanceOf(AppLoginAttemptPolicy.class, context.loginAttemptPolicy());
        return null;
      });
    }
  }

  @Test
  @DisplayName("registered next to jCustos: already the first lookup on a platform-loader thread finds them")
  void firstLookupUnderAForeignLoaderAsksTheLoaderOfJCustos() throws Exception {
    registerAll(classPath);
    // a web application: jCustos and the registrations in one child loader of the platform
    List<URL> urls = new ArrayList<>(classPathOfThisTest());
    urls.add(classPath.toUri().toURL());
    try (URLClassLoader webApplication = new URLClassLoader(urls.toArray(URL[]::new),
        ClassLoader.getPlatformClassLoader())) {
      Class<?> contextType = Class.forName(JCustosContext.class.getName(), true, webApplication);
      assertTrue(contextType != JCustosContext.class, "the premise: a copy of jCustos of its own");
      Object context = contextType.getMethod("createIsolated").invoke(null);

      Map<String, String> found = onThread(ClassLoader.getPlatformClassLoader(), () -> Map.of(
          "clientAddressResolver", className(invoke(context, "clientAddressResolver")),
          "roleHierarchy", className(invoke(context, "roleHierarchy")),
          "loginAttemptPolicy", className(invoke(context, "loginAttemptPolicy")),
          "findSubjectIdResolver", className(((Optional<?>) invoke(context,
              "findSubjectIdResolver")).orElseThrow())));

      assertEquals(AppClientAddressResolver.class.getName(), found.get("clientAddressResolver"));
      assertEquals(AppRoleHierarchy.class.getName(), found.get("roleHierarchy"));
      assertEquals(AppLoginAttemptPolicy.class.getName(), found.get("loginAttemptPolicy"));
      assertEquals(AppSubjectIdResolver.class.getName(), found.get("findSubjectIdResolver"));
    }
  }

  @Test
  @DisplayName("nothing registered: the in-memory default keeps its instance across loaders, announced once")
  void withoutRegistrationTheDefaultStaysOneInstanceAndIsAnnouncedOnce() throws Exception {
    JCustosContext context = JCustosContext.createIsolated();
    try (URLClassLoader empty = new URLClassLoader(new URL[0], getClass().getClassLoader())) {
      AtomicReference<LoginAttemptPolicy> first = new AtomicReference<>();
      String log = capturingStdErr(() -> {
        first.set(onThread(ClassLoader.getPlatformClassLoader(), context::loginAttemptPolicy));
        for (ClassLoader loader : List.of(ClassLoader.getPlatformClassLoader(), empty,
            getClass().getClassLoader(), ClassLoader.getPlatformClassLoader())) {
          assertSame(first.get(), onThread(loader, context::loginAttemptPolicy),
              "the counters of the default must not be lost");
        }
      });
      assertInstanceOf(InMemoryLoginAttemptPolicy.class, first.get());
      assertTrue(context.findLoginAttemptPolicy().isEmpty(), "a default is no registration");
      assertEquals(1, count(FALLBACK_WARNING, log), log);
    }
  }

  @Test
  @DisplayName("a service set explicitly is never replaced by a registration found later")
  void anExplicitlySetServiceIsNotReplaced() throws Exception {
    registerAll(classPath);
    JCustosContext context = JCustosContext.createIsolated();
    RoleHierarchy explicit = held -> Set.of(held);
    context.setRoleHierarchy(explicit);
    context.setClientAddressResolver(DefaultClientAddressResolver.INSTANCE);
    try (URLClassLoader application = new URLClassLoader(
        new URL[]{classPath.toUri().toURL()}, getClass().getClassLoader())) {
      onThread(application, () -> {
        assertSame(explicit, context.roleHierarchy());
        assertSame(DefaultClientAddressResolver.INSTANCE, context.clientAddressResolver(),
            "the default set on purpose is a decision, not a fallback");
        return null;
      });
    }
  }

  @Test
  @DisplayName("the default singleton set explicitly while it is the default in force stays")
  void theDefaultSingletonSetExplicitlyStays() throws Exception {
    registerAll(classPath);
    JCustosContext context = JCustosContext.createIsolated();
    try (URLClassLoader application = new URLClassLoader(
        new URL[]{classPath.toUri().toURL()}, getClass().getClassLoader())) {
      // the defaults are in force and marked as defaults
      onThread(ClassLoader.getPlatformClassLoader(), () -> {
        assertSame(NoopRoleHierarchy.INSTANCE, context.roleHierarchy());
        assertSame(DefaultClientAddressResolver.INSTANCE, context.clientAddressResolver());
        return null;
      });
      // the same instances, now set on purpose: the mark goes with the setter
      context.setRoleHierarchy(NoopRoleHierarchy.INSTANCE);
      context.setClientAddressResolver(DefaultClientAddressResolver.INSTANCE);

      onThread(application, () -> {
        assertSame(NoopRoleHierarchy.INSTANCE, context.roleHierarchy(),
            "an explicit choice is never replaced by a registration");
        assertSame(DefaultClientAddressResolver.INSTANCE, context.clientAddressResolver());
        return null;
      });
    }
  }

  @Test
  @DisplayName("a remembered empty lookup - lock-free hint included - is forgotten by a setter")
  void aSetterForgetsTheRememberedEmptyLookup() throws Exception {
    Path late = Files.createDirectories(classPath.resolve("late"));
    JCustosContext context = JCustosContext.createIsolated();
    try (URLClassLoader application = new URLClassLoader(
        new URL[]{late.toUri().toURL()}, getClass().getClassLoader())) {
      // nothing registered yet: the default applies, the empty lookup is remembered
      onThread(application, () -> {
        for (int call = 0; call < 3; call++) {
          assertSame(NoopRoleHierarchy.INSTANCE, context.roleHierarchy());
        }
        return null;
      });
      register(late, RoleHierarchy.class, AppRoleHierarchy.class);
      onThread(application, () -> {
        assertSame(NoopRoleHierarchy.INSTANCE, context.roleHierarchy(),
            "under the same loader the lookup is not repeated on every call");
        return null;
      });

      context.setRoleHierarchy(null);

      onThread(application, () -> {
        assertInstanceOf(AppRoleHierarchy.class, context.roleHierarchy(),
            "after the setter the lookup runs again under the loader");
        return null;
      });
    }
  }

  @Test
  @DisplayName("end to end over a loopback HttpServer: after a first lookup on the common pool, "
      + "two forwarded addresses keep separate login counters")
  void forwardedAddressesKeepSeparateCountersAfterACommonPoolLookup() throws Exception {
    register(classPath, ClientAddressResolver.class, LoopbackProxyResolver.class);
    JCustosContext context = JCustosContext.createIsolated();
    InMemoryLoginAttemptPolicy logins = new InMemoryLoginAttemptPolicy(
        LoginAttemptLimits.defaults().withAddressLimit(new LoginAttemptLimits.AddressLimit(
            3, Duration.ofMinutes(5), Duration.ofMinutes(1), Duration.ofMinutes(10))),
        Clock.systemUTC(), null);
    context.setLoginAttemptPolicy(logins);

    try (URLClassLoader application = new URLClassLoader(
        new URL[]{classPath.toUri().toURL()}, getClass().getClassLoader())) {
      // a start-up task on the common pool touches the slot first and sees no registration
      assertSame(DefaultClientAddressResolver.INSTANCE,
          CompletableFuture.supplyAsync(context::clientAddressResolver).get());

      // the reverse proxy is this loopback client; the request threads run under the
      // application's loader, as the threads of a servlet container do
      ExecutorService requestThreads = Executors.newFixedThreadPool(2, runnable -> {
        Thread thread = new Thread(runnable, "sl022-request");
        thread.setContextClassLoader(application);
        return thread;
      });
      HttpServer server = HttpServer.create(
          new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
      server.createContext("/login", exchange -> failedLogin(context, exchange));
      server.setExecutor(requestThreads);
      server.start();
      try {
        String base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
            + server.getAddress().getPort() + "/login?user=";
        HttpClient client = HttpClient.newHttpClient();
        for (int attempt = 1; attempt <= 3; attempt++) {
          HttpResponse<String> failed = login(client, base + "user-" + attempt, "198.51.100.1");
          assertEquals(HttpStatus.UNAUTHORIZED.code(), failed.statusCode());
          assertEquals("198.51.100.1", failed.body(),
              "the counter key is the forwarded client, not the proxy");
        }

        assertEquals(HttpStatus.TOO_MANY_REQUESTS.code(),
            login(client, base + "user-4", "198.51.100.1").statusCode(),
            "the address that failed three times is locked");
        HttpResponse<String> other = login(client, base + "user-5", "198.51.100.2");
        assertEquals(HttpStatus.UNAUTHORIZED.code(), other.statusCode(),
            "a second client behind the same proxy keeps a counter of its own");
        assertEquals("198.51.100.2", other.body());
      } finally {
        server.stop(0);
        requestThreads.shutdownNow();
      }
    }
  }

  /** The application's login endpoint: every attempt fails; locked addresses get 429. */
  private static void failedLogin(JCustosContext context, HttpExchange exchange)
      throws IOException {
    try (exchange) {
      String peer = exchange.getRemoteAddress().getAddress().getHostAddress();
      ClientRequestView view = ClientRequestView.of(peer, exchange.getRequestHeaders()::get);
      String client = context.clientAddressResolver().resolve(view).orElse(peer);
      String user = exchange.getRequestURI().getQuery().substring("user=".length());
      LoginAttemptContext attempt = LoginAttemptContext.now(user, client, null);
      LoginAttemptPolicy policy = context.loginAttemptPolicy();
      int status;
      if (policy.beforeAttempt(attempt) instanceof LoginAttemptDecision.LockedOut) {
        status = HttpStatus.TOO_MANY_REQUESTS.code();
      } else {
        policy.recordFailure(attempt);
        status = HttpStatus.UNAUTHORIZED.code();
      }
      byte[] body = client.getBytes(StandardCharsets.UTF_8);
      exchange.sendResponseHeaders(status, body.length);
      exchange.getResponseBody().write(body);
    }
  }

  private static HttpResponse<String> login(HttpClient client, String uri, String forwardedFor)
      throws IOException, InterruptedException {
    return client.send(HttpRequest.newBuilder(URI.create(uri))
            .header(TrustedProxyClientAddressResolver.X_FORWARDED_FOR, forwardedFor)
            .POST(HttpRequest.BodyPublishers.noBody())
            .build(),
        HttpResponse.BodyHandlers.ofString());
  }

  // ── helpers ──

  private static void registerAll(Path root) throws IOException {
    register(root, ClientAddressResolver.class, AppClientAddressResolver.class);
    register(root, RoleHierarchy.class, AppRoleHierarchy.class);
    register(root, LoginAttemptPolicy.class, AppLoginAttemptPolicy.class);
    register(root, SubjectIdResolver.class, AppSubjectIdResolver.class);
  }

  private static void register(Path root, Class<?> service, Class<?> provider) throws IOException {
    Path dir = Files.createDirectories(root.resolve("META-INF/services"));
    Files.writeString(dir.resolve(service.getName()), provider.getName() + "\n");
  }

  private static <T> T onThread(ClassLoader contextLoader, Callable<T> action) throws Exception {
    AtomicReference<T> result = new AtomicReference<>();
    AtomicReference<Throwable> failure = new AtomicReference<>();
    Thread thread = new Thread(() -> {
      try {
        result.set(action.call());
      } catch (Throwable t) {
        failure.set(t);
      }
    }, "sl022-" + contextLoader);
    thread.setContextClassLoader(contextLoader);
    thread.start();
    thread.join();
    if (failure.get() instanceof Error error) {
      throw error;
    }
    if (failure.get() instanceof Exception exception) {
      throw exception;
    }
    return result.get();
  }

  private static Object invoke(Object target, String method) throws Exception {
    Method accessor = target.getClass().getMethod(method);
    return accessor.invoke(target);
  }

  private static String className(Object value) {
    return value.getClass().getName();
  }

  /**
   * The class path this test runs with, as URLs; a manifest-only jar of the test runner is
   * followed by {@link URLClassLoader} through its {@code Class-Path}.
   */
  private static List<URL> classPathOfThisTest() throws MalformedURLException {
    List<URL> urls = new ArrayList<>();
    for (String entry : System.getProperty("java.class.path").split(File.pathSeparator)) {
      if (!entry.isBlank()) {
        urls.add(Paths.get(entry).toUri().toURL());
      }
    }
    return urls;
  }

  private static int count(Pattern pattern, String text) {
    Matcher matcher = pattern.matcher(text);
    int found = 0;
    while (matcher.find()) {
      found++;
    }
    return found;
  }

  /** Runs {@code action} and returns what slf4j-simple wrote to {@code System.err} meanwhile. */
  private static String capturingStdErr(ThrowingRunnable action) throws Exception {
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      action.run();
    } finally {
      System.setErr(original);
    }
    return captured.toString(StandardCharsets.UTF_8);
  }

  @FunctionalInterface
  private interface ThrowingRunnable {
    void run() throws Exception;
  }

  // ── providers, loaded by ServiceLoader through their public no-argument constructor ──

  /** The application's trusted-proxy resolver. */
  public static final class AppClientAddressResolver implements ClientAddressResolver {
    @Override
    public Optional<String> resolve(ClientRequestView request) {
      return Optional.of("203.0.113.7");
    }
  }

  /** The application's trusted-proxy resolver: the proxy is the loopback client. */
  public static final class LoopbackProxyResolver implements ClientAddressResolver {
    private final TrustedProxyClientAddressResolver delegate =
        new TrustedProxyClientAddressResolver(List.of("127.0.0.1", "::1"));

    @Override
    public Optional<String> resolve(ClientRequestView request) {
      return delegate.resolve(request);
    }
  }

  /** The application's role hierarchy. */
  public static final class AppRoleHierarchy implements RoleHierarchy {
    @Override
    public Set<RoleName> impliedRoles(RoleName held) {
      return Set.of(held);
    }
  }

  /** The application's login-attempt policy, standing in for a store-backed one. */
  public static final class AppLoginAttemptPolicy implements LoginAttemptPolicy {
    @Override
    public LoginAttemptDecision beforeAttempt(LoginAttemptContext context) {
      return LoginAttemptDecision.allowed();
    }

    @Override
    public void recordSuccess(LoginAttemptContext context) {
      // nothing to count in this fixture
    }

    @Override
    public void recordFailure(LoginAttemptContext context) {
      // nothing to count in this fixture
    }
  }

  /** The application's subject id resolver. */
  public static final class AppSubjectIdResolver implements SubjectIdResolver<Object> {
    @Override
    public SubjectId resolve(Object subject) {
      return SubjectId.of("app");
    }
  }
}
