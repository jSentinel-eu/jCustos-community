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
package eu.jsentinel.jcustos.identity.oidc.vaadin;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.identity.oidc.InMemorySessionRegistry;
import eu.jsentinel.jcustos.oidc.api.SessionRegistry;
import com.vaadin.browserless.internal.MockVaadin;
import com.vaadin.flow.server.SessionDestroyEvent;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.WrappedSession;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL093 (CWE-401, CWE-770): the back-channel registry of the {@code jcustos-vaadin-oidc-hardening}
 * skill. Until 00.87.00 it held every registered {@link WrappedSession} in an unbounded static map
 * that no template cleaned, while the skill promised a cleanup on session destroy; the bounded key
 * index could forget an entry the map kept, and the registration ran before the session id
 * rotated, so a cleanup would not have found it.
 *
 * <p>The template is rendered and compiled with the JDK's compiler against this module's class
 * path; the cleanup is the library's real {@link VaadinSessionRegistryCleanup} on a real Vaadin
 * session of the browserless service. Sessions that need not be live are JDK dynamic proxies of
 * {@link WrappedSession}. The init listener and the skill text are checked as text. No mocks.
 */
@DisplayName("SL093 - the back-channel registry template is bounded and cleaned on session destroy")
class BackChannelRegistrySkillTemplateTest {

  private static final Path HARDENING = Path.of("docs", "skills", "claude",
      "jcustos-vaadin-oidc-hardening");
  private static final String PACKAGE = "probe.sl093";
  private static final String REGISTRY = PACKAGE + ".security.oidc.VaadinBackChannelSessionRegistry";
  private static final String ISSUER = "https://idp.example";

  @Test
  @DisplayName("a session that ends on its own leaves both indexes through VaadinSessionRegistryCleanup")
  void destroyedSession_leavesTheRegistry(@TempDir Path work) throws Exception {
    try (URLClassLoader loader = compileRegistry(work)) {
      Object registry = newRegistry(loader, 100);
      MockVaadin.setup();
      try {
        VaadinSession session = VaadinSession.getCurrent();
        track(registry, "alice", "sid-1", session.getSession());
        track(registry, "bob", "sid-2", fakeSession("another-session"));
        assertEquals(2, count(registry, "trackedSessionCount"));

        new VaadinSessionRegistryCleanup((SessionRegistry) registry)
            .sessionDestroy(new SessionDestroyEvent(VaadinService.getCurrent(), session));

        assertEquals(1, count(registry, "trackedSessionCount"), "the live session is released");
        assertEquals(1, count(registry, "indexedSessionCount"), "and its key is gone");
      } finally {
        MockVaadin.tearDown();
      }
    }
  }

  @Test
  @DisplayName("SC074: a full registry refuses and invalidates the new session; every registered session stays reachable")
  void bound_refusesAndInvalidatesTheNewSession(@TempDir Path work) throws Exception {
    try (URLClassLoader loader = compileRegistry(work)) {
      Object registry = newRegistry(loader, 3);
      Set<String> invalidated = ConcurrentHashMap.newKeySet();
      for (int i = 0; i < 10; i++) {
        Result<?, ?> outcome = track(registry, "user-" + i, "sid-" + i,
            recordingSession("session-" + i, invalidated));
        assertEquals(i < 3, outcome.isSuccess(), "registration " + i);
      }

      assertEquals(3, count(registry, "trackedSessionCount"), "the live sessions are bounded");
      assertEquals(3, count(registry, "indexedSessionCount"), "and stay paired with the key index");
      assertEquals(Set.of("session-3", "session-4", "session-5", "session-6", "session-7",
          "session-8", "session-9"), invalidated, "every refused session is invalidated");
      SessionRegistry spi = (SessionRegistry) registry;
      assertEquals(Set.of(SessionRef.of("session-0")),
          spi.terminate(ISSUER, Optional.of("user-0"), Optional.empty()),
          "the session registered first is still reachable for a back-channel logout");
      assertEquals(Set.of(), spi.terminate(ISSUER, Optional.of("user-9"), Optional.empty()),
          "a refused session was never registered");
      assertEquals(2, count(registry, "trackedSessionCount"),
          "a terminated session leaves the live sessions as well");
    }
  }

  @Test
  @DisplayName("SC074: a subject at its own bound gives up its oldest session, which the registry ends")
  void subjectBound_endsTheDisplacedSession(@TempDir Path work) throws Exception {
    try (URLClassLoader loader = compileRegistry(work)) {
      Object registry = newRegistry(loader, 1_000);
      track(registry, "bob", "sid-bob", recordingSession("bob-session", ConcurrentHashMap.newKeySet()));
      Set<String> invalidated = ConcurrentHashMap.newKeySet();
      int perSubject = InMemorySessionRegistry.DEFAULT_MAX_SESSIONS_PER_SUBJECT;
      for (int i = 0; i <= perSubject; i++) {
        assertTrue(track(registry, "alice", "sid-" + i,
            recordingSession("alice-" + i, invalidated)).isSuccess());
      }

      assertEquals(Set.of("alice-0"), invalidated, "the displaced session is ended");
      assertEquals(perSubject + 1, count(registry, "trackedSessionCount"));
      assertEquals(perSubject + 1, count(registry, "indexedSessionCount"));
      SessionRegistry spi = (SessionRegistry) registry;
      assertEquals(Set.of(SessionRef.of("bob-session")),
          spi.terminate(ISSUER, Optional.of("bob"), Optional.empty()),
          "another subject's session is never displaced");
      assertEquals(perSubject, spi.terminate(ISSUER, Optional.of("alice"), Optional.empty()).size());
    }
  }

  @Test
  @DisplayName("the init listener wires the cleanup, and the skill registers after the rotation")
  void listenerAndSkill_wireTheCleanup() throws IOException {
    String listener = read(HARDENING.resolve("references")
        .resolve("BackChannelLogoutInitListener.java.tmpl"));
    String skill = read(HARDENING.resolve("SKILL.md"));
    String registry = read(HARDENING.resolve("references")
        .resolve("VaadinBackChannelSessionRegistry.java.tmpl"));

    assertTrue(listener.contains("addSessionDestroyListener(\n"
            + "        new VaadinSessionRegistryCleanup(VaadinBackChannelSessionRegistry.instance()))"),
        "the init listener registers the library's cleanup over the registry");
    assertFalse(registry.contains("ConcurrentHashMap"),
        "until 00.87.00 the live sessions sat in an unbounded ConcurrentHashMap");
    assertFalse(skill.contains("Cleaned on session destroy."),
        "the old promise without wiring is gone");
    int rotated = skill.indexOf("protected void onSessionRotated(String previousSessionId,");
    assertTrue(rotated > 0, "the skill registers in onSessionRotated(...)");
    assertTrue(skill.indexOf("VaadinBackChannelSessionRegistry.register(", rotated) > rotated,
        "the registration call sits in onSessionRotated(...)");
    assertTrue(skill.contains("Do not register in `onTokens(...)`"), skill);
  }

  // ── helpers ────────────────────────────────────────────────────

  private static URLClassLoader compileRegistry(Path work) throws IOException {
    JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
    assertNotNull(compiler, "the tests run on a JDK with the java.compiler module");
    Path sources = Files.createDirectories(work.resolve("src")
        .resolve(PACKAGE.replace('.', '/')).resolve("security").resolve("oidc"));
    Path classes = Files.createDirectories(work.resolve("classes"));
    Path source = sources.resolve("VaadinBackChannelSessionRegistry.java");
    Files.writeString(source, read(HARDENING.resolve("references")
            .resolve("VaadinBackChannelSessionRegistry.java.tmpl"))
        .replace("{{BASE_PACKAGE}}", PACKAGE));
    ByteArrayOutputStream diagnostics = new ByteArrayOutputStream();
    int exit = compiler.run(null, diagnostics, diagnostics, "-proc:none",
        "-classpath", System.getProperty("java.class.path"), "-d", classes.toString(),
        source.toString());
    assertEquals(0, exit, diagnostics.toString(StandardCharsets.UTF_8));
    return new URLClassLoader(new URL[]{classes.toUri().toURL()},
        BackChannelRegistrySkillTemplateTest.class.getClassLoader());
  }

  private static Object newRegistry(ClassLoader loader, int maxSessions) throws Exception {
    Constructor<?> constructor = loader.loadClass(REGISTRY).getDeclaredConstructor(int.class);
    constructor.setAccessible(true);
    return constructor.newInstance(maxSessions);
  }

  private static Result<?, ?> track(Object registry, String subject, String sid,
                                    WrappedSession session) throws Exception {
    Method track = registry.getClass().getDeclaredMethod("track", String.class, String.class,
        Optional.class, WrappedSession.class);
    track.setAccessible(true);
    return (Result<?, ?>) track.invoke(registry, ISSUER, subject, Optional.of(sid), session);
  }

  private static int count(Object registry, String method) throws Exception {
    Method counter = registry.getClass().getDeclaredMethod(method);
    counter.setAccessible(true);
    return (int) counter.invoke(registry);
  }

  /** SC074: a session that only has an id and records its invalidation by id. */
  private static WrappedSession recordingSession(String id, Set<String> invalidated) {
    return (WrappedSession) Proxy.newProxyInstance(WrappedSession.class.getClassLoader(),
        new Class<?>[]{WrappedSession.class}, (proxy, method, args) -> switch (method.getName()) {
          case "getId" -> id;
          case "invalidate" -> {
            invalidated.add(id);
            yield null;
          }
          case "hashCode" -> System.identityHashCode(proxy);
          case "equals" -> proxy == args[0];
          case "toString" -> "session " + id;
          default -> null;
        });
  }

  /** A session that only has an id; invalidating it does nothing. */
  private static WrappedSession fakeSession(String id) {
    return (WrappedSession) Proxy.newProxyInstance(WrappedSession.class.getClassLoader(),
        new Class<?>[]{WrappedSession.class}, (proxy, method, args) -> switch (method.getName()) {
          case "getId" -> id;
          case "hashCode" -> System.identityHashCode(proxy);
          case "equals" -> proxy == args[0];
          case "toString" -> "session " + id;
          default -> null;
        });
  }

  private static String read(Path relative) throws IOException {
    for (Path dir = Path.of("").toAbsolutePath(); dir != null; dir = dir.getParent()) {
      Path candidate = dir.resolve(relative);
      if (Files.isRegularFile(candidate)) {
        return Files.readString(candidate);
      }
    }
    return Assumptions.abort("the skill sources are not part of this source tree: " + relative);
  }
}
