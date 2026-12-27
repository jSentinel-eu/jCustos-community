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

import eu.jsentinel.jcustos.authorization.api.AccessDeniedException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.annotation.processing.Processor;
import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.StandardLocation;
import javax.tools.ToolProvider;
import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.ServiceLoader;
import java.util.Set;
import java.util.stream.Collectors;

import static eu.jsentinel.jcustos.processor.GeneratedWrapperHarness.bindSubject;
import static eu.jsentinel.jcustos.processor.GeneratedWrapperHarness.call;
import static eu.jsentinel.jcustos.processor.GeneratedWrapperHarness.unbindSubject;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC021 (CWE-862, CWE-696): the {@code @Secured} wrapper is generated from the members the
 * class has in the round in which it is processed. Lombok inserts members while annotations
 * are processed - {@code @Setter} in the same round, and only before a processor that runs
 * after it, {@code @Delegate} in a later round. Such a method was inherited by the wrapper
 * without a guard, the build stayed green and the wrapper index listed the class as covered.
 * Now every written wrapper is checked against the current members of its source class in
 * each later round, and a public, overridable method it does not override fails the build.
 *
 * <p>The cases run the real Lombok processor through the JDK compiler; the order of the
 * processors passed to the task is the order of {@code <annotationProcessorPaths>}. The
 * compiler writes into real directories, as in a build.
 */
@DisplayName("SC021 - a member added after the @Secured wrapper was generated fails the build")
class SecuredLateMemberProcessorTest {

  private static final String ADDED = "processing/method-added-after-wrapper";
  private static final String NOT_WRAPPED = "processing/method-not-wrapped";
  private static final String UNENFORCEABLE = "processing/unenforceable-security-annotation";
  private static final String NO_DENY_BY_DEFAULT = "processing/deny-by-default-not-applied";
  private static final String INDEX_PATH = "META-INF/jcustos/generated-wrappers.idx";
  private static final String ATTACKER = "attacker@example.invalid";
  private static final String LOMBOK_PROCESSOR =
      "lombok.launch.AnnotationProcessorHider$AnnotationProcessor";

  private static final String STORE = """
      package p;
      public class Store {
        public void purgeAll() { }
      }
      """;

  /** Fall N of the proof of concept: a setter and a delegate under a class-level restriction. */
  private static final String SVC_SETTER_AND_DELEGATE = """
      package p;
      import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
      import eu.jsentinel.jcustos.authorization.annotations.Secured;
      @Secured @RequiresRole("ADMIN")
      public class Svc {
        @lombok.Setter private String adminEmail;
        @lombok.experimental.Delegate private final Store store = new Store();
        public void ping() { }
        public String adminEmail() { return adminEmail; }
      }
      """;

  private static final String SVC_DELEGATE_ONLY = """
      package p;
      import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
      import eu.jsentinel.jcustos.authorization.annotations.Secured;
      @Secured @RequiresRole("ADMIN")
      public class Svc {
        @lombok.experimental.Delegate private final Store store = new Store();
        public void ping() { }
      }
      """;

  private static final String SVC_SETTER_ONLY = """
      package p;
      import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
      import eu.jsentinel.jcustos.authorization.annotations.Secured;
      @Secured @RequiresRole("ADMIN")
      public class Svc {
        @lombok.Setter private String adminEmail;
        public void ping() { }
        public String adminEmail() { return adminEmail; }
      }
      """;

  private static final String CFG_ON_METHOD = """
      package p;
      import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
      import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
      import eu.jsentinel.jcustos.authorization.annotations.Secured;
      @Secured
      public class Cfg {
        @lombok.Setter(onMethod_ = @RequiresPermission("cfg:write")) private String adminEmail;
        @RequiresRole("ADMIN") public void ping() { }
      }
      """;

  private static final String CFG_EXCLUDED = """
      package p;
      import com.svenruppert.proxybuilder.annotations.ProxyBuilderOptions;
      import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
      import eu.jsentinel.jcustos.authorization.annotations.Secured;
      @Secured @ProxyBuilderOptions(excludeMethodNames = "setAdminEmail")
      public class Cfg {
        @lombok.Setter private String adminEmail;
        @RequiresRole("ADMIN") public void ping() { }
      }
      """;

  private static final String CFG_EXCLUDED_UNDER_CLASS_RESTRICTION = """
      package p;
      import com.svenruppert.proxybuilder.annotations.ProxyBuilderOptions;
      import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
      import eu.jsentinel.jcustos.authorization.annotations.Secured;
      @Secured @RequiresRole("ADMIN") @ProxyBuilderOptions(excludeMethodNames = "setAdminEmail")
      public class Cfg {
        @lombok.Setter private String adminEmail;
        public void ping() { }
      }
      """;

  /** No Lombok annotation at all: the control fixture of an ordinary @Secured class. */
  private static final String VAULT = """
      package p;
      import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
      import eu.jsentinel.jcustos.authorization.annotations.Secured;
      @Secured public class Vault {
        @RequiresRole("ADMIN") public String open() { return "VAULT OPEN"; }
        @RequiresRole("ADMIN") public String open(String drawer) { return drawer; }
        public <T extends Number> T count(T value) { return value; }
      }
      """;

  /** SL125: two overloads whose parameter types print alike ({@code T}) in the base processor. */
  private static final String PICKER = """
      package p;
      import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
      import eu.jsentinel.jcustos.authorization.annotations.Secured;
      @Secured public class Picker {
        @RequiresRole("ADMIN") public <T extends Number> T pick(T value) { return value; }
        @RequiresRole("ADMIN") public <T extends CharSequence> T pick(T value) { return value; }
      }
      """;

  @TempDir
  Path work;

  @AfterEach
  void tearDown() {
    GeneratedWrapperHarness.resetServices();
  }

  // ── case 1 and 2: the gap of the proof of concept fails the build ─

  @Test
  @DisplayName("case 1: Lombok after jCustos-processor - setter and delegate fail the build, no index row")
  void lombokAfterProcessor_setterAndDelegate_failTheBuild() throws IOException {
    Outcome outcome = compile(Order.JCUSTOS_FIRST,
        source("Store", STORE), source("Svc", SVC_SETTER_AND_DELEGATE));

    assertFalse(outcome.success(), outcome.toString());
    assertTrue(outcome.hasError(ADDED + ": Svc#setAdminEmail(java.lang.String) was added to the "
        + "@Secured class after its wrapper p.SvcSecured had been generated"), outcome.toString());
    assertTrue(outcome.hasError(ADDED + ": Svc#purgeAll()"), outcome.toString());
    assertTrue(outcome.hasError("Put lombok before jCustos-processor in annotationProcessorPaths, "
        + "and do not use @Delegate on @Secured classes."), outcome.toString());
    assertFalse(outcome.hasError(ADDED + ": Svc#ping()"), outcome.toString());
    assertFalse(outcome.hasError(ADDED + ": Svc#adminEmail()"), outcome.toString());
    assertEquals(1, outcome.errorCount(ADDED + ": Svc#purgeAll()"),
        "a member is reported once, not again in every later round: " + outcome);
    assertEquals(List.of(), indexRows("Svc"),
        "a wrapper that misses a member must not be listed as covering its class");
  }

  @Test
  @DisplayName("case 2: Lombok before jCustos-processor - a delegate still fails the build")
  void lombokBeforeProcessor_delegate_failsTheBuild() throws IOException {
    Outcome outcome = compile(Order.LOMBOK_FIRST,
        source("Store", STORE), source("Svc", SVC_DELEGATE_ONLY));

    assertFalse(outcome.success(), outcome.toString());
    assertTrue(outcome.hasError(ADDED + ": Svc#purgeAll() was added to the @Secured class after "
        + "its wrapper p.SvcSecured had been generated"), outcome.toString());
    assertEquals(List.of(), indexRows("Svc"));
  }

  // ── case 3: Lombok before the processor, without a delegate ───────

  @Test
  @DisplayName("case 3: Lombok before jCustos-processor, setter only - wrapped, indexed and enforced")
  void lombokBeforeProcessor_setter_isWrappedAndEnforced() throws Throwable {
    Outcome outcome = compile(Order.LOMBOK_FIRST, source("Svc", SVC_SETTER_ONLY));

    assertTrue(outcome.success(), outcome.toString());
    assertFalse(outcome.hasError(ADDED), outcome.toString());
    assertEquals(List.of(row("Svc", "ping,adminEmail,setAdminEmail")), indexRows("Svc"));

    GeneratedWrapperHarness.installServices();
    try (URLClassLoader loader = classesLoader()) {
      Class<?> wrapperType = Class.forName("p.SvcSecured", true, loader);
      assertTrue(declaredMethodNames(wrapperType).contains("setAdminEmail"),
          "the wrapper must override the Lombok setter");
      Object svc = wrapperType.getDeclaredConstructor().newInstance();

      unbindSubject();
      assertThrows(AccessDeniedException.class, () -> call(svc, "setAdminEmail", ATTACKER));
      assertThrows(AccessDeniedException.class, () -> call(svc, "ping"));

      bindSubject("admin", Set.of("ADMIN"), Set.of());
      call(svc, "setAdminEmail", "ops@example.invalid");
      call(svc, "ping");
      assertEquals("ops@example.invalid", call(svc, "adminEmail"));
    }
  }

  // ── case 4: a restriction set through onMethod_ ───────────────────

  @Test
  @DisplayName("case 4: @Setter(onMethod_ = @RequiresPermission) after jCustos-processor fails the build")
  void onMethodRestriction_lombokAfterProcessor_failsTheBuild() throws IOException {
    Outcome outcome = compile(Order.JCUSTOS_FIRST, source("Cfg", CFG_ON_METHOD));

    assertFalse(outcome.success(), outcome.toString());
    assertTrue(outcome.hasError(ADDED + ": Cfg#setAdminEmail(java.lang.String)"),
        outcome.toString());
    assertEquals(List.of(), indexRows("Cfg"));
  }

  // ── case 5: a class without Lombok members is unchanged ───────────

  @Test
  @DisplayName("case 5: a @Secured class without Lombok members compiles as before, in both orders")
  void classWithoutLombokMembers_isUnchanged() throws IOException {
    for (Order order : Order.values()) {
      Path classes = work.resolve("classes");
      Outcome outcome = compile(order, source("Vault", VAULT));

      assertTrue(outcome.success(), order + ": " + outcome);
      assertFalse(outcome.hasError(ADDED), outcome.toString());
      assertFalse(outcome.hasError(NOT_WRAPPED), outcome.toString());
      assertEquals(List.of(row("Vault", "open")), indexRows("Vault"), order.name());
      deleteRecursively(classes);
    }
  }

  // ── case 6: a deliberately excluded member ────────────────────────

  @Test
  @DisplayName("case 6: a Lombok setter excluded through excludeMethodNames is no late member")
  void excludedLombokMember_isNotReported() throws IOException {
    Outcome outcome = compile(Order.JCUSTOS_FIRST, source("Cfg", CFG_EXCLUDED));

    assertTrue(outcome.success(), outcome.toString());
    assertFalse(outcome.hasError(ADDED), outcome.toString());
    assertTrue(outcome.hasWarning(NO_DENY_BY_DEFAULT + ": Cfg#setAdminEmail is not overridden"),
        "the deny-by-default warning applies to a late member as to a written one: " + outcome);
    assertEquals(List.of(row("Cfg", "ping")), indexRows("Cfg"));
  }

  @Test
  @DisplayName("case 6b: an excluded Lombok setter under a class-level restriction is unenforceable")
  void excludedLombokMemberUnderClassRestriction_failsTheBuild() throws IOException {
    Outcome outcome = compile(Order.JCUSTOS_FIRST,
        source("Cfg", CFG_EXCLUDED_UNDER_CLASS_RESTRICTION));

    assertFalse(outcome.success(), outcome.toString());
    assertFalse(outcome.hasError(ADDED), outcome.toString());
    assertTrue(outcome.hasError(UNENFORCEABLE + ": the class-level restriction @RequiresRole of "
        + "Cfg applies to Cfg#setAdminEmail"), outcome.toString());
    assertEquals(List.of(), indexRows("Cfg"));
  }

  // ── decision SC021-D3: an overload the base processor left out ────

  @Test
  @DisplayName("SC021-D3: an overload present at generation but left out by the base processor fails the build")
  void overloadLeftOutByTheBaseProcessor_failsTheBuild() throws IOException {
    Outcome outcome = compile(Order.JCUSTOS_FIRST, source("Picker", PICKER));

    assertFalse(outcome.success(), outcome.toString());
    assertTrue(outcome.hasError(NOT_WRAPPED + ": Picker#pick(java.lang.CharSequence) is public and "
        + "overridable, but the generated wrapper p.PickerSecured does not override it"),
        outcome.toString());
    assertFalse(outcome.hasError(NOT_WRAPPED + ": Picker#pick(java.lang.Number)"), outcome.toString());
    assertFalse(outcome.hasError(ADDED), outcome.toString());
    assertEquals(1, outcome.errorCount(NOT_WRAPPED), outcome.toString());
    assertEquals(List.of(), indexRows("Picker"));
    assertFalse(Files.exists(work.resolve("generated/p/PickerSecured.java")),
        "SL125: a wrapper that leaves an overload out must not be written at all");
  }

  // ── SL125: overloads the base processor merges ────────────────────

  /** SL125 case 2: the colliding overload is declared in a superclass. */
  private static final String PICKER_BASE = """
      package p;
      import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
      public class PickerBase {
        @RequiresRole("ADMIN") public <T extends CharSequence> T pick(T value) { return value; }
      }
      """;

  private static final String PICKER_WITH_BASE = """
      package p;
      import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
      import eu.jsentinel.jcustos.authorization.annotations.Secured;
      @Secured public class Picker extends PickerBase {
        @RequiresRole("ADMIN") public <T extends Number> T pick(T value) { return value; }
      }
      """;

  /** SL125 case 3: the colliding overload carries no annotation (deny-by-default applies). */
  private static final String PICKER_UNANNOTATED = """
      package p;
      import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
      import eu.jsentinel.jcustos.authorization.annotations.Secured;
      @Secured public class Picker {
        @RequiresRole("ADMIN") public <T extends Number> T pick(T value) { return value; }
        public <T extends CharSequence> T pick(T value) { return value; }
      }
      """;

  /** SL125 case 4: overloads with distinct concrete parameter types. */
  private static final String PICKER_CONCRETE = """
      package p;
      import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
      import eu.jsentinel.jcustos.authorization.annotations.Secured;
      @Secured public class Picker {
        @RequiresRole("ADMIN") public Integer pick(Integer value) { return value; }
        @RequiresRole("ADMIN") public String pick(String value) { return value; }
      }
      """;

  @Test
  @DisplayName("SL125 case 2: an overload in a superclass that the base processor merges fails the build")
  void overloadInSuperclass_failsTheBuild() throws IOException {
    Outcome outcome = compile(Order.JCUSTOS_FIRST,
        source("PickerBase", PICKER_BASE), source("Picker", PICKER_WITH_BASE));

    assertFalse(outcome.success(), outcome.toString());
    assertEquals(1, outcome.errorCount(NOT_WRAPPED + ": Picker#pick("), outcome.toString());
    assertFalse(outcome.hasError(ADDED), outcome.toString());
    assertEquals(List.of(), indexRows("Picker"));
    assertFalse(Files.exists(work.resolve("generated/p/PickerSecured.java")), outcome.toString());
  }

  @Test
  @DisplayName("SL125 case 3: an unannotated overload the base processor merges fails the build")
  void unannotatedOverload_failsTheBuild() throws IOException {
    Outcome outcome = compile(Order.JCUSTOS_FIRST, source("Picker", PICKER_UNANNOTATED));

    assertFalse(outcome.success(), outcome.toString());
    assertTrue(outcome.hasError(NOT_WRAPPED + ": Picker#pick(java.lang.CharSequence)"),
        "deny-by-default cannot reach an overload the wrapper does not override: " + outcome);
    assertEquals(List.of(), indexRows("Picker"));
    assertFalse(Files.exists(work.resolve("generated/p/PickerSecured.java")), outcome.toString());
  }

  @Test
  @DisplayName("SL125 case 4: overloads with distinct parameter types compile and are both guarded")
  void overloadsWithDistinctParameterTypes_areBothGuarded() throws Throwable {
    Outcome outcome = compile(Order.JCUSTOS_FIRST, source("Picker", PICKER_CONCRETE));

    assertTrue(outcome.success(), outcome.toString());
    assertFalse(outcome.hasError(NOT_WRAPPED), outcome.toString());
    assertEquals(List.of(row("Picker", "pick")), indexRows("Picker"));

    GeneratedWrapperHarness.installServices();
    try (URLClassLoader loader = classesLoader()) {
      Class<?> wrapperType = Class.forName("p.PickerSecured", true, loader);
      Object picker = wrapperType.getDeclaredConstructor().newInstance();
      Method pickInteger = wrapperType.getMethod("pick", Integer.class);
      Method pickString = wrapperType.getMethod("pick", String.class);
      assertEquals(wrapperType, pickInteger.getDeclaringClass());
      assertEquals(wrapperType, pickString.getDeclaringClass());

      unbindSubject();
      assertThrows(AccessDeniedException.class, () -> invoke(picker, pickInteger, 7));
      assertThrows(AccessDeniedException.class, () -> invoke(picker, pickString, "text"));

      bindSubject("admin", Set.of("ADMIN"), Set.of());
      assertEquals(7, invoke(picker, pickInteger, 7));
      assertEquals("text", invoke(picker, pickString, "text"));
    }
  }

  private static Object invoke(Object target, Method method, Object argument) throws Throwable {
    try {
      return method.invoke(target, argument);
    } catch (InvocationTargetException e) {
      throw e.getCause();
    }
  }

  // ── helpers ──────────────────────────────────────────────────────

  /** The order of the processors, as in {@code <annotationProcessorPaths>}. */
  private enum Order {
    JCUSTOS_FIRST, LOMBOK_FIRST;

    List<Processor> processors() {
      Processor lombok = lombokProcessor();
      Processor jCustos = new SecuredAnnotationProcessor();
      return this == JCUSTOS_FIRST ? List.of(jCustos, lombok) : List.of(lombok, jCustos);
    }
  }

  /**
   * The Lombok processor, discovered as javac discovers it - through the service file in the
   * Lombok jar; its class is not accessible from outside its package.
   */
  private static Processor lombokProcessor() {
    return ServiceLoader.load(Processor.class, SecuredLateMemberProcessorTest.class.getClassLoader())
        .stream()
        .filter(provider -> provider.type().getName().equals(LOMBOK_PROCESSOR))
        .map(ServiceLoader.Provider::get)
        .findFirst()
        .orElseThrow(() -> new AssertionError("Lombok is not on the test class path"));
  }

  private static String row(String source, String methods) {
    return "p." + source + ":p." + source + "Secured:proxybuilder:"
        + SecuredAnnotationProcessor.proxyBuilderVersion() + ":" + methods + ":secured";
  }

  private record Outcome(boolean success, List<Diagnostic<? extends JavaFileObject>> diagnostics) {
    boolean hasError(String text) {
      return errorCount(text) > 0;
    }

    long errorCount(String text) {
      return diagnostics.stream().filter(d -> d.getKind() == Diagnostic.Kind.ERROR
          && d.getMessage(Locale.ROOT).contains(text)).count();
    }

    boolean hasWarning(String text) {
      return diagnostics.stream().anyMatch(d -> (d.getKind() == Diagnostic.Kind.WARNING
          || d.getKind() == Diagnostic.Kind.MANDATORY_WARNING)
          && d.getMessage(Locale.ROOT).contains(text));
    }

    @Override
    public String toString() {
      StringBuilder text = new StringBuilder("success=").append(success);
      diagnostics.forEach(d -> text.append("\n  ").append(d.getKind()).append(' ')
          .append(d.getSource() == null ? "" : d.getSource().getName() + ": ")
          .append(d.getMessage(Locale.ROOT)));
      return text.toString();
    }
  }

  private Path source(String simpleName, String code) throws IOException {
    Path dir = Files.createDirectories(work.resolve("src/p"));
    return Files.writeString(dir.resolve(simpleName + ".java"), code);
  }

  /** The wrapper-index rows of {@code p.<simpleName>}; empty when no index was written. */
  private List<String> indexRows(String simpleName) {
    Path index = work.resolve("classes").resolve(INDEX_PATH);
    if (!Files.exists(index)) {
      return List.of();
    }
    try {
      return Files.readAllLines(index, StandardCharsets.UTF_8).stream()
          .filter(row -> row.startsWith("p." + simpleName + ":"))
          .toList();
    } catch (IOException e) {
      throw new AssertionError(e);
    }
  }

  private URLClassLoader classesLoader() throws IOException {
    return new URLClassLoader(new URL[]{work.resolve("classes").toUri().toURL()},
        SecuredLateMemberProcessorTest.class.getClassLoader());
  }

  private static Set<String> declaredMethodNames(Class<?> type) {
    return Arrays.stream(type.getDeclaredMethods())
        .filter(method -> !method.isSynthetic())
        .map(Method::getName)
        .collect(Collectors.toSet());
  }

  private static void deleteRecursively(Path directory) throws IOException {
    if (!Files.exists(directory)) {
      return;
    }
    try (var paths = Files.walk(directory)) {
      for (Path path : paths.sorted((a, b) -> b.getNameCount() - a.getNameCount()).toList()) {
        Files.delete(path);
      }
    }
  }

  private Outcome compile(Order order, Path... sources) throws IOException {
    Path classes = Files.createDirectories(work.resolve("classes"));
    Path generated = work.resolve("generated");
    deleteRecursively(generated);
    Files.createDirectories(generated);
    List<String> arguments = new ArrayList<>(List.of("-proc:full"));
    JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
    DiagnosticCollector<JavaFileObject> collector = new DiagnosticCollector<>();
    try (StandardJavaFileManager files =
             javac.getStandardFileManager(collector, Locale.ROOT, StandardCharsets.UTF_8)) {
      files.setLocationFromPaths(StandardLocation.CLASS_OUTPUT, List.of(classes));
      files.setLocationFromPaths(StandardLocation.SOURCE_OUTPUT, List.of(generated));
      JavaCompiler.CompilationTask task = javac.getTask(null, files, collector, arguments, null,
          files.getJavaFileObjectsFromPaths(List.of(sources)));
      task.setProcessors(order.processors());
      boolean success = task.call();
      return new Outcome(success, List.copyOf(collector.getDiagnostics()));
    }
  }

}
