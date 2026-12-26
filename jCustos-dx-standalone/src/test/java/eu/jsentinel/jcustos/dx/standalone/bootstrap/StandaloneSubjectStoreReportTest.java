/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.dx.standalone.bootstrap;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStore;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.standalone.StandaloneLoginFlow;
import eu.jsentinel.jcustos.standalone.ThreadLocalSubjectStore;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.IOException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

import static eu.jsentinel.jcustos.dx.standalone.bootstrap.StandaloneJCustosBootstrapImpl.AMBIGUOUS_SUBJECT_STORE;
import static eu.jsentinel.jcustos.dx.standalone.bootstrap.StandaloneJCustosBootstrapImpl.MISSING_SUBJECT_STORE;
import static eu.jsentinel.jcustos.dx.standalone.bootstrap.StandaloneJCustosBootstrapImpl.THREAD_PROPAGATION_WITH_SHARED_STORE;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL172 (CWE-684, CWE-392): without {@code .subjectStore(...)} the standalone bootstrap reports
 * the subject store the resolver actually hands out - a store set before {@code install()} as
 * {@code pre-set}, the registered one as {@code spi-registered} - refuses an unresolvable one as
 * {@code missing-subject-store} or {@code ambiguous-subject-store}, and runs the SB59 check
 * against that store. Until 00.87.00 it listed a {@link ThreadLocalSubjectStore} it never
 * installed. Real stores, real {@code META-INF/services} files on a context class loader, the
 * real {@link StandaloneLoginFlow}.
 */
@DisplayName("SL172 - the standalone bootstrap reports the subject store in force")
class StandaloneSubjectStoreReportTest {

  private static final String SERVICE_FILE =
      "META-INF/services/" + SubjectStore.class.getName();

  @TempDir
  Path services;

  /** A second store that all threads share, registered through {@code META-INF/services}. */
  public static final class SecondSubjectStore implements SubjectStore {
    private final Map<Class<?>, Object> entries = new ConcurrentHashMap<>();

    @Override
    public <T> Optional<T> currentSubject(Class<T> subjectType) {
      return Optional.ofNullable(subjectType.cast(entries.get(subjectType)));
    }

    @Override
    public <T> void setCurrentSubject(T subject, Class<T> subjectType) {
      entries.put(subjectType, subject);
    }

    @Override
    public <T> void deleteCurrentSubject(Class<T> subjectType) {
      entries.remove(subjectType);
    }
  }

  private final FakeAuthenticationService<String, String> authentication =
      FakeAuthenticationService.<String, String>forType(String.class)
          .register("alice-secret", "alice");

  @BeforeEach
  @AfterEach
  void resetGlobals() {
    StandaloneThreadPropagationContext.reset();
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  private StandaloneJCustosBootstrap bootstrap(JCustosBootstrapMode mode) {
    return StandaloneSecurity.bootstrap()
        .mode(mode)
        .denyByDefault(true)
        .audit(a -> a.logging())
        .logout(new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class))
        .authentication(authentication)
        .authorization(new FakeAuthorizationService<String>());
  }

  @Test
  @DisplayName("a store set before install() stays in force and is listed as pre-set")
  void preSetStoreIsReported() {
    InMemorySubjectStore preSet = new InMemorySubjectStore();
    SubjectStores.setSubjectStore(preSet);

    JCustosRuntime runtime = bootstrap(JCustosBootstrapMode.DEVELOPMENT).install();

    RegisteredJCustosService entry = entry(runtime);
    assertEquals(InMemorySubjectStore.class, entry.impl());
    assertEquals("pre-set", entry.source());
    assertFalse(entry.defaulted());
    assertSame(preSet, SubjectStores.subjectStore());
  }

  @Test
  @DisplayName("a pre-set shared store with inheritOnSubmit() is the SB59 finding: WARNING in DEVELOPMENT")
  void preSetSharedStoreIsCheckedInDevelopment() {
    SubjectStores.setSubjectStore(new InMemorySubjectStore());

    JCustosRuntime runtime = bootstrap(JCustosBootstrapMode.DEVELOPMENT)
        .threadPropagation(t -> t.inheritOnSubmit())
        .install();

    JCustosBootstrapWarning finding = runtime.warnings().stream()
        .filter(w -> THREAD_PROPAGATION_WITH_SHARED_STORE.equals(w.code()))
        .findFirst()
        .orElseThrow(() -> new AssertionError("no SB59 finding: " + runtime.warnings()));
    assertEquals(Severity.WARNING, finding.severity());
    assertTrue(finding.message().contains(InMemorySubjectStore.class.getName()),
        finding.message());
  }

  @Test
  @DisplayName("a pre-set shared store with inheritOnSubmit() refuses the start in STRICT")
  void preSetSharedStoreRefusesStrict() {
    SubjectStores.setSubjectStore(new InMemorySubjectStore());

    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> bootstrap(JCustosBootstrapMode.STRICT)
            .threadPropagation(t -> t.inheritOnSubmit())
            .install());

    assertTrue(refused.warnings().stream()
            .anyMatch(w -> THREAD_PROPAGATION_WITH_SHARED_STORE.equals(w.code())
                && w.severity() == Severity.ERROR),
        () -> "warnings: " + refused.warnings());
  }

  @Test
  @DisplayName("two registered stores are ambiguous-subject-store: ERROR, STRICT refuses the start")
  void twoRegistrationsAreAmbiguous() throws IOException {
    Path dir = Files.createDirectories(services.resolve("META-INF/services"));
    Files.writeString(dir.resolve(SubjectStore.class.getName()),
        SecondSubjectStore.class.getName() + "\n");

    JCustosRuntime runtime = withRegistrations(
        () -> bootstrap(JCustosBootstrapMode.DEVELOPMENT).install());
    JCustosBootstrapWarning finding = finding(runtime.warnings(), AMBIGUOUS_SUBJECT_STORE);
    assertEquals(Severity.ERROR, finding.severity());
    assertTrue(finding.message().contains(SecondSubjectStore.class.getName())
            && finding.message().contains(ThreadLocalSubjectStore.class.getName()),
        finding.message());
    assertTrue(runtime.services().stream().noneMatch(s -> s.spi() == SubjectStore.class),
        "an unresolvable store is not listed: " + runtime.services());

    SubjectStores.reset();
    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> withRegistrations(() -> bootstrap(JCustosBootstrapMode.STRICT).install()));
    assertEquals(Severity.ERROR, finding(refused.warnings(), AMBIGUOUS_SUBJECT_STORE).severity());
  }

  @Test
  @DisplayName("the single registered ThreadLocalSubjectStore is listed as spi-registered, without a finding")
  void singleRegistrationIsSpiRegistered() {
    JCustosRuntime runtime = bootstrap(JCustosBootstrapMode.STRICT)
        .threadPropagation(t -> t.inheritOnSubmit())
        .install();

    RegisteredJCustosService entry = entry(runtime);
    assertEquals(ThreadLocalSubjectStore.class, entry.impl());
    assertEquals("spi-registered", entry.source());
    assertTrue(runtime.warnings().stream().noneMatch(w -> w.code().endsWith("subject-store")
            || THREAD_PROPAGATION_WITH_SHARED_STORE.equals(w.code())),
        runtime.warnings().toString());
    assertSame(SubjectStores.subjectStore().getClass(), entry.impl());
  }

  @Test
  @DisplayName("end to end: after a login the report and the store in force agree")
  void reportMatchesTheStoreOfALogin() {
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    JCustosRuntime runtime = bootstrap(JCustosBootstrapMode.DEVELOPMENT).install();

    StandaloneLoginFlow<String, String> loginFlow =
        new StandaloneLoginFlow<>(authentication, Clock.systemUTC());
    assertInstanceOf(StandaloneLoginFlow.LoginResult.Success.class,
        loginFlow.login("alice-secret", "alice"));

    assertEquals(entry(runtime).impl(), SubjectStores.subjectStore().getClass());
    assertEquals(Optional.of("alice"),
        SubjectStores.subjectStore().currentSubject(String.class));
    loginFlow.logout();
  }

  @Test
  @DisplayName("no registered store anywhere is missing-subject-store (ERROR)")
  void noRegistrationIsMissing() throws Exception {
    List<URL> classPath = new ArrayList<>();
    for (String entry : System.getProperty("java.class.path").split(File.pathSeparator)) {
      classPath.add(Path.of(entry).toUri().toURL());
    }
    Thread thread = Thread.currentThread();
    ClassLoader previous = thread.getContextClassLoader();
    // an own copy of jCustos that sees every class but no SubjectStore registration
    try (URLClassLoader isolated = new WithoutSubjectStoreRegistration(
        classPath.toArray(URL[]::new))) {
      thread.setContextClassLoader(isolated);
      Object builder = Class.forName(StandaloneSecurity.class.getName(), true, isolated)
          .getMethod("bootstrap").invoke(null);
      Object runtime = Class.forName(StandaloneJCustosBootstrap.class.getName(), true, isolated)
          .getMethod("install").invoke(builder);
      List<?> warnings = (List<?>) runtime.getClass().getMethod("warnings").invoke(runtime);
      Object missing = warnings.stream()
          .filter(w -> MISSING_SUBJECT_STORE.equals(invoke(w, "code")))
          .findFirst()
          .orElseThrow(() -> new AssertionError("no " + MISSING_SUBJECT_STORE + ": " + warnings));
      assertEquals("ERROR", invoke(missing, "severity").toString());
    } finally {
      thread.setContextClassLoader(previous);
    }
  }

  // ── helpers ──────────────────────────────────────────────────────

  /** A class loader over the whole class path that hides the SubjectStore registrations. */
  private static final class WithoutSubjectStoreRegistration extends URLClassLoader {
    WithoutSubjectStoreRegistration(URL[] urls) {
      super(urls, ClassLoader.getPlatformClassLoader());
    }

    @Override
    public Enumeration<URL> findResources(String name) throws IOException {
      return SERVICE_FILE.equals(name) ? Collections.emptyEnumeration() : super.findResources(name);
    }

    @Override
    public URL findResource(String name) {
      return SERVICE_FILE.equals(name) ? null : super.findResource(name);
    }
  }

  private static Object invoke(Object target, String method) {
    try {
      var accessor = target.getClass().getMethod(method);
      accessor.setAccessible(true);
      return accessor.invoke(target);
    } catch (ReflectiveOperationException e) {
      throw new AssertionError(e);
    }
  }

  /** Runs {@code action} with the temporary directory on the thread's context class loader. */
  private <T> T withRegistrations(Supplier<T> action) {
    Thread thread = Thread.currentThread();
    ClassLoader previous = thread.getContextClassLoader();
    try (URLClassLoader loader = new URLClassLoader(new URL[] {services.toUri().toURL()},
        StandaloneSubjectStoreReportTest.class.getClassLoader())) {
      thread.setContextClassLoader(loader);
      return action.get();
    } catch (IOException e) {
      throw new AssertionError(e);
    } finally {
      thread.setContextClassLoader(previous);
    }
  }

  private static RegisteredJCustosService entry(JCustosRuntime runtime) {
    return runtime.services().stream().filter(s -> s.spi() == SubjectStore.class).findFirst()
        .orElseThrow(() -> new AssertionError("SubjectStore not listed: " + runtime.services()));
  }

  private static JCustosBootstrapWarning finding(List<JCustosBootstrapWarning> warnings,
                                                 String code) {
    return warnings.stream().filter(w -> code.equals(w.code())).findFirst()
        .orElseThrow(() -> new AssertionError(code + " not reported: " + warnings));
  }
}
