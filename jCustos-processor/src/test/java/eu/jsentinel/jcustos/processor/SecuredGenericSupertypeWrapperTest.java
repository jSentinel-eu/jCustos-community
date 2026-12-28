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
package eu.jsentinel.jcustos.processor;

import com.google.testing.compile.Compilation;
import com.google.testing.compile.Compiler;
import com.google.testing.compile.JavaFileObjects;
import eu.jsentinel.jcustos.authorization.api.AccessDeniedException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.tools.JavaFileObject;
import javax.tools.StandardLocation;
import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import static com.google.testing.compile.CompilationSubject.assertThat;
import static eu.jsentinel.jcustos.processor.GeneratedWrapperHarness.bindSubject;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC102 (CWE-862, CWE-697): the proxybuilder base processor copies the signature of a method
 * inherited from a generic supertype as it is declared there - {@code handle(Message)} for
 * {@code Handler<Message>} - and sets no {@code @Override}. When the type variable's name
 * resolves to a visible type, the generated method compiled as an overload, the inherited
 * method ran without the guard, and build, processor checks and wrapper index all reported the
 * class as protected.
 *
 * <p>Now every generated method carries {@code @Override}, an inherited generic method that no
 * method of the type closure overrides is the compile error
 * {@code processing/method-not-overridden} at the {@code @Secured} class (no wrapper, no index
 * row), and the superfluous copy of one that a more derived method overrides is dropped.
 *
 * <p>No mocks: the real {@link SecuredAnnotationProcessor} through compile-testing, the wrapper
 * run against the real {@code JCustosEnforcer} with the hand-written services of
 * {@link GeneratedWrapperHarness}. Calls go through the method of the supertype - as a virtual
 * call through the declared type does - and not through {@code GeneratedWrapperHarness#call},
 * which could pick the overload.
 */
@DisplayName("SC102 - a @Secured wrapper overrides inherited generic methods or is not generated")
class SecuredGenericSupertypeWrapperTest {

  private static final String NOT_OVERRIDDEN = "processing/method-not-overridden";
  private static final String INDEX_PATH = "META-INF/jcustos/generated-wrappers.idx";

  private static final JavaFileObject PAYLOAD = JavaFileObjects.forSourceString("p.Payload", """
      package p;
      public interface Payload { }
      """);
  private static final JavaFileObject MESSAGE = JavaFileObjects.forSourceString("p.Message", """
      package p;
      public class Message implements Payload { }
      """);
  /** The type variable carries the name of the visible class p.Message. */
  private static final JavaFileObject HANDLER = JavaFileObjects.forSourceString("p.Handler", """
      package p;
      public abstract class Handler<Message> {
        public static int ran;
        public void handle(Message m) { ran++; }
      }
      """);

  @BeforeEach
  void installServices() {
    GeneratedWrapperHarness.installServices();
  }

  @AfterEach
  void resetServices() {
    GeneratedWrapperHarness.resetServices();
  }

  private static Compilation compile(JavaFileObject... sources) {
    return Compiler.javac().withProcessors(new SecuredAnnotationProcessor()).compile(sources);
  }

  private static void assertRefused(Compilation compilation, String wrapper, String... fragments) {
    assertThat(compilation).failed();
    assertThat(compilation).hadErrorContaining(NOT_OVERRIDDEN);
    for (String fragment : fragments) {
      assertThat(compilation).hadErrorContaining(fragment);
    }
    // generated files are unavailable after a failed compilation; that every error is the
    // processor's own shows that no wrapper source reached javac (an overload or an
    // unresolved type variable in it would add an error of javac's own)
    assertTrue(compilation.errors().stream()
            .allMatch(error -> error.getMessage(Locale.ROOT).startsWith(NOT_OVERRIDDEN)),
        "no wrapper may be generated: " + wrapper + " " + compilation.errors());
  }

  @Test
  @DisplayName("case f: a class-wide restriction over an inherited handle(Message) refuses the wrapper")
  void classWideRestriction_inheritedGenericMethod_isRefused() {
    JavaFileObject svc = JavaFileObjects.forSourceString("p.Svc", """
        package p;
        import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
        import eu.jsentinel.jcustos.authorization.annotations.Secured;
        @Secured @RequiresRole("ADMIN")
        public class Svc extends Handler<Payload> {
          protected Svc() { }
          public void ping() { }
        }
        """);

    assertRefused(compile(PAYLOAD, MESSAGE, HANDLER, svc), "p.SvcSecured",
        "p.Handler#handle(Message)", "handle(p.Payload)");
  }

  @Test
  @DisplayName("case g: a restriction on the supertype method itself refuses the wrapper")
  void restrictionOnSupertypeMethod_isRefused() {
    JavaFileObject event = JavaFileObjects.forSourceString("q.Event", """
        package q;
        public class Event { }
        """);
    JavaFileObject handler = JavaFileObjects.forSourceString("q.Handler", """
        package q;
        import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
        public abstract class Handler<Event> {
          @RequiresRole("ADMIN") public void handle(Event e) { }
        }
        """);
    JavaFileObject svc = JavaFileObjects.forSourceString("q.Svc", """
        package q;
        import eu.jsentinel.jcustos.authorization.annotations.Secured;
        @Secured
        public class Svc extends Handler<Object> {
          protected Svc() { }
          public void ping() { }
        }
        """);

    assertRefused(compile(event, handler, svc), "q.SvcSecured",
        "q.Handler#handle(Event)", "handle(java.lang.Object)");
  }

  @Test
  @DisplayName("deny-by-default: an unannotated class with the same form is refused as well")
  void unannotatedClass_inheritedGenericMethod_isRefused() {
    JavaFileObject svc = JavaFileObjects.forSourceString("p.Svc", """
        package p;
        import eu.jsentinel.jcustos.authorization.annotations.Secured;
        @Secured
        public class Svc extends Handler<Payload> {
          protected Svc() { }
        }
        """);

    assertRefused(compile(PAYLOAD, MESSAGE, HANDLER, svc), "p.SvcSecured");
  }

  @Test
  @DisplayName("case t: a type variable T without a type of that name is refused readably")
  void typeVariableWithoutVisibleType_isRefused() {
    JavaFileObject handler = JavaFileObjects.forSourceString("t.Handler", """
        package t;
        public abstract class Handler<T> {
          public void handle(T m) { }
        }
        """);
    JavaFileObject svc = JavaFileObjects.forSourceString("t.Svc", """
        package t;
        import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
        import eu.jsentinel.jcustos.authorization.annotations.Secured;
        @Secured @RequiresRole("ADMIN")
        public class Svc extends Handler<String> {
          protected Svc() { }
        }
        """);

    assertRefused(compile(handler, svc), "t.SvcSecured", "t.Handler#handle(T)",
        "handle(java.lang.String)");
  }

  @Test
  @DisplayName("an override in the @Secured class is wrapped with the guard; the copy of the inherited one is dropped")
  void overrideInSecuredClass_isWrappedAndGuarded() throws Exception {
    JavaFileObject svc = JavaFileObjects.forSourceString("p.Svc", """
        package p;
        import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
        import eu.jsentinel.jcustos.authorization.annotations.Secured;
        @Secured @RequiresRole("ADMIN")
        public class Svc extends Handler<Payload> {
          public Svc() { }
          @Override public void handle(Payload m) { super.handle(m); }
        }
        """);

    Compilation compilation = compile(PAYLOAD, MESSAGE, HANDLER, svc);
    assertThat(compilation).succeeded();
    GeneratedWrapperHarness harness =
        GeneratedWrapperHarness.of(GeneratedWrapperHarness.classFiles(compilation));
    Class<?> wrapperType = harness.load("p.SvcSecured");
    assertEquals(List.of("handle(p.Payload)"), declaredNonSynthetic(wrapperType, "handle"));

    Object wrapper = harness.newWrapper("p.Svc");
    Object message = harness.load("p.Message").getDeclaredConstructor().newInstance();
    Method throughSupertype = harness.load("p.Handler").getMethod("handle", Object.class);
    Method throughSource = harness.load("p.Svc").getMethod("handle", harness.load("p.Payload"));

    bindSubject("bob", Set.of(), Set.of());
    assertDenied(throughSupertype, wrapper, message);
    assertDenied(throughSource, wrapper, message);

    bindSubject("root", Set.of("ADMIN"), Set.of());
    throughSupertype.invoke(wrapper, message);
    assertEquals(1, harness.load("p.Handler").getField("ran").getInt(null));
  }

  @Test
  @DisplayName("case i: implements Repo<String> with its own save(String) compiles, and save is guarded")
  void implementsGenericInterface_ownMethod_compilesAndIsGuarded() throws Exception {
    JavaFileObject repo = JavaFileObjects.forSourceString("s.Repo", """
        package s;
        public interface Repo<T> { void save(T value); }
        """);
    JavaFileObject svc = JavaFileObjects.forSourceString("s.Svc", """
        package s;
        import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
        import eu.jsentinel.jcustos.authorization.annotations.Secured;
        @Secured
        public class Svc implements Repo<String> {
          public Svc() { }
          @RequiresRole("ADMIN") public void save(String s) { }
        }
        """);

    Compilation compilation = compile(repo, svc);
    assertThat(compilation).succeeded();
    GeneratedWrapperHarness harness =
        GeneratedWrapperHarness.of(GeneratedWrapperHarness.classFiles(compilation));
    assertEquals(List.of("save(java.lang.String)"),
        declaredNonSynthetic(harness.load("s.SvcSecured"), "save"));

    Object wrapper = harness.newWrapper("s.Svc");
    bindSubject("bob", Set.of(), Set.of());
    assertDenied(harness.load("s.Repo").getMethod("save", Object.class), wrapper, "x");
    assertDenied(harness.load("s.Svc").getMethod("save", String.class), wrapper, "x");
    assertTrue(indexOf(compilation).contains("s.Svc:s.SvcSecured:"), indexOf(compilation));
  }

  @Test
  @DisplayName("counter-check: a wrapper without generic supertypes carries @Override on every method")
  void plainWrapper_carriesOverride() throws IOException {
    JavaFileObject svc = JavaFileObjects.forSourceString("u.Svc", """
        package u;
        import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
        import eu.jsentinel.jcustos.authorization.annotations.Secured;
        @Secured
        public class Svc {
          protected Svc() { }
          @RequiresRole("ADMIN") public String read(String id) { return id; }
          public void ping() { }
        }
        """);

    Compilation compilation = compile(svc);
    assertThat(compilation).succeeded();
    String source = compilation.generatedSourceFile("u.SvcSecured").orElseThrow()
        .getCharContent(true).toString();
    assertEquals(2, source.split("@Override", -1).length - 1, source);
  }

  // ── helpers ──

  private static List<String> declaredNonSynthetic(Class<?> type, String name) {
    return Arrays.stream(type.getDeclaredMethods())
        .filter(method -> method.getName().equals(name) && !method.isSynthetic()
            && !method.isBridge())
        .map(method -> name + Arrays.stream(method.getParameterTypes()).map(Class::getName)
            .collect(java.util.stream.Collectors.joining(",", "(", ")")))
        .toList();
  }

  private static void assertDenied(Method method, Object target, Object argument) {
    InvocationTargetException thrown = assertThrows(InvocationTargetException.class,
        () -> method.invoke(target, argument));
    assertInstanceOf(AccessDeniedException.class, thrown.getCause());
  }

  private static String indexOf(Compilation compilation) {
    try {
      return compilation.generatedFile(StandardLocation.CLASS_OUTPUT, INDEX_PATH).orElseThrow()
          .getCharContent(true).toString();
    } catch (IOException e) {
      throw new AssertionError(e);
    }
  }
}
