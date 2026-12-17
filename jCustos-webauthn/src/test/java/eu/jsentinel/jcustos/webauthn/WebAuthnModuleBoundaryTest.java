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
package eu.jsentinel.jcustos.webauthn;

import eu.jsentinel.jcustos.credential.webauthn.CeremonyId;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnCeremonyService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.RecordComponent;
import java.lang.reflect.Type;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Architecture rule of 00.86.00 (Architecture 2.1, review finding G05): webauthn4j is used in
 * {@code jCustos-webauthn} and nowhere else. The enforcer executions
 * {@code ban-json-libraries} keep webauthn4j and Jackson 3 off the class path of the modules
 * without Vaadin; in the Vaadin modules Jackson 3 arrives with Flow and cannot be banned, so
 * this test is the guard there: no main source of another reactor module may import
 * {@code com.webauthn4j}. Test sources may (an adapter test feeds emulator JSON).
 *
 * <p>Second rule: the public surface of this module names no webauthn4j or Jackson type, so
 * that the integration modules can use it without importing either.</p>
 *
 * <p>Third rule (RF12, exit review 14.12.2026): {@link DefaultWebAuthnCeremonyService} is the
 * only public way to start or finish a ceremony. The verification core
 * {@link WebAuthnCeremonies} is package-private and has no start or finish path, so no
 * integrator can finish an assertion without the key status, the lockout and throttling of the
 * sign-in path, the stored counter and the suspension of a key whose counter went back
 * (Architecture 6.3, 6.6).</p>
 */
@DisplayName("S1 — webauthn4j stays inside jCustos-webauthn")
class WebAuthnModuleBoundaryTest {

  private static final Pattern WEBAUTHN4J = Pattern.compile("^\\s*import\\s+(static\\s+)?com\\.webauthn4j\\.",
      Pattern.MULTILINE);
  private static final Pattern QUALIFIED = Pattern.compile("[^\\w.]com\\.webauthn4j\\.[a-z]");
  private static final String THIS_MODULE = "jCustos-webauthn";
  private static final List<String> FOREIGN_PREFIXES = List.of("com.webauthn4j.", "tools.jackson.", "com.fasterxml.jackson.");

  @Test
  @DisplayName("no main source outside jCustos-webauthn uses com.webauthn4j")
  void noWebAuthn4jOutsideTheModule() throws Exception {
    Path module = moduleDirectory();
    Path reactor = module.getParent();
    Set<String> offenders = new TreeSet<>();
    int modules = 0;
    int files = 0;
    try (Stream<Path> children = Files.list(reactor)) {
      for (Path candidate : children.sorted().toList()) {
        Path sources = candidate.resolve("src/main/java");
        if (!Files.isRegularFile(candidate.resolve("pom.xml")) || !Files.isDirectory(sources)
            || candidate.getFileName().toString().equals(THIS_MODULE)) {
          continue;
        }
        modules++;
        for (Path file : javaFiles(sources)) {
          files++;
          String text = Files.readString(file, StandardCharsets.UTF_8);
          if (WEBAUTHN4J.matcher(text).find() || QUALIFIED.matcher(text).find()) {
            offenders.add(reactor.relativize(file).toString());
          }
        }
      }
    }
    // Self-checks: the walk saw the reactor, and the detector recognises this module's imports.
    assertTrue(modules >= 20, "expected the reactor modules next to " + module + ", found " + modules);
    assertTrue(files > 500, "expected the main sources of the reactor, found " + files);
    long ownImports = 0;
    for (Path file : javaFiles(module.resolve("src/main/java"))) {
      if (WEBAUTHN4J.matcher(Files.readString(file, StandardCharsets.UTF_8)).find()) {
        ownImports++;
      }
    }
    assertTrue(ownImports > 0, "the detector no longer recognises the imports of " + THIS_MODULE);
    assertTrue(offenders.isEmpty(), "webauthn4j belongs in " + THIS_MODULE + " only (Architecture 2.1): " + offenders);
  }

  @Test
  @DisplayName("the public API of the module names no webauthn4j or Jackson type")
  void publicSurfaceIsLibraryFree() throws Exception {
    List<Class<?>> types = moduleTypes();
    Set<String> leaks = new TreeSet<>();
    int publicTypes = 0;
    for (Class<?> type : types) {
      if (!Modifier.isPublic(type.getModifiers())) {
        continue;
      }
      publicTypes++;
      check(leaks, type, "extends", type.getGenericSuperclass());
      for (Type implemented : type.getGenericInterfaces()) {
        check(leaks, type, "implements", implemented);
      }
      for (Method method : type.getDeclaredMethods()) {
        if (Modifier.isPublic(method.getModifiers()) || Modifier.isProtected(method.getModifiers())) {
          check(leaks, type, method.getName(), method.getGenericReturnType());
          for (Type parameter : method.getGenericParameterTypes()) {
            check(leaks, type, method.getName(), parameter);
          }
          for (Type thrown : method.getGenericExceptionTypes()) {
            check(leaks, type, method.getName(), thrown);
          }
        }
      }
      for (Constructor<?> constructor : type.getDeclaredConstructors()) {
        if (Modifier.isPublic(constructor.getModifiers())) {
          for (Type parameter : constructor.getGenericParameterTypes()) {
            check(leaks, type, "<init>", parameter);
          }
        }
      }
      for (Field field : type.getDeclaredFields()) {
        if (Modifier.isPublic(field.getModifiers())) {
          check(leaks, type, field.getName(), field.getGenericType());
        }
      }
      if (type.isRecord()) {
        for (RecordComponent component : type.getRecordComponents()) {
          check(leaks, type, component.getName(), component.getGenericType());
        }
      }
    }
    // S2b moved the shared value types (CredentialId, CeremonyError ...) to jCustos-core, where
    // the bannedDependencies rules keep them free of webauthn4j and Jackson.
    assertTrue(publicTypes >= 8, "expected the public types of the module, found " + publicTypes);
    assertTrue(leaks.isEmpty(), "public API exposes library types: " + leaks);
  }

  @Test
  @DisplayName("RF12: the verification core is package-private and has no start or finish path")
  void verificationCoreHasNoPublicCeremonyPath() {
    Class<?> core = WebAuthnCeremonies.class;
    assertFalse(Modifier.isPublic(core.getModifiers()) || Modifier.isProtected(core.getModifiers()),
        "WebAuthnCeremonies must stay package-private: a finish path outside the service skips the key "
            + "status, the lockout, the throttles and the counter persistence (Architecture 6.3, 6.6)");
    Set<String> exposed = new TreeSet<>();
    for (Method method : core.getDeclaredMethods()) {
      String name = method.getName();
      if (Modifier.isPublic(method.getModifiers()) || Modifier.isProtected(method.getModifiers())
          || name.startsWith("start") || name.startsWith("finish")) {
        exposed.add(name);
      }
    }
    for (Constructor<?> constructor : core.getDeclaredConstructors()) {
      if (Modifier.isPublic(constructor.getModifiers()) || Modifier.isProtected(constructor.getModifiers())) {
        exposed.add("<init>");
      }
    }
    assertTrue(exposed.isEmpty(), "WebAuthnCeremonies exposes a ceremony path: " + exposed);
  }

  @Test
  @DisplayName("RF12: no public method outside the WebAuthnCeremonyService can start or finish a ceremony")
  void onlyTheServiceRunsCeremonies() throws Exception {
    Set<String> offenders = new TreeSet<>();
    Set<String> serviceEntries = new TreeSet<>();
    for (Class<?> type : moduleTypes()) {
      if (!Modifier.isPublic(type.getModifiers())) {
        continue;
      }
      boolean service = WebAuthnCeremonyService.class.isAssignableFrom(type);
      for (Method method : type.getDeclaredMethods()) {
        if (!Modifier.isPublic(method.getModifiers()) && !Modifier.isProtected(method.getModifiers())) {
          continue;
        }
        if (ceremonyPath(method)) {
          (service ? serviceEntries : offenders).add(type.getSimpleName() + "." + method.getName());
        }
      }
    }
    // Self-check: the detector recognises the service's own entry points.
    assertTrue(serviceEntries.containsAll(Set.of("DefaultWebAuthnCeremonyService.finishAuthentication",
            "DefaultWebAuthnCeremonyService.finishRegistration", "DefaultWebAuthnCeremonyService.startAuthentication",
            "DefaultWebAuthnCeremonyService.startRegistration")),
        "the detector no longer recognises the service's ceremony methods: " + serviceEntries);
    assertTrue(offenders.isEmpty(), "only the WebAuthnCeremonyService may start or finish a ceremony (RF12): "
        + offenders);
  }

  /**
   * A method that starts or finishes a ceremony: by its name, by taking the client's response
   * next to a {@link CeremonyId}, or by answering with a verified assertion.
   */
  private static boolean ceremonyPath(Method method) {
    String name = method.getName();
    if (name.startsWith("start") || name.startsWith("finish")) {
      return true;
    }
    boolean takesCeremonyId = false;
    for (Class<?> parameter : method.getParameterTypes()) {
      takesCeremonyId |= parameter == CeremonyId.class;
    }
    String returned = method.getGenericReturnType().getTypeName();
    return takesCeremonyId
        || returned.contains(VerifiedAssertion.class.getName())
        || returned.contains(eu.jsentinel.jcustos.credential.webauthn.VerifiedAssertion.class.getName());
  }

  private static List<Class<?>> moduleTypes() throws Exception {
    Path classes = Path.of(WebAuthnCeremonies.class.getProtectionDomain().getCodeSource().getLocation().toURI());
    List<Class<?>> types = new ArrayList<>();
    try (Stream<Path> files = Files.walk(classes)) {
      for (Path file : files.filter(f -> f.toString().endsWith(".class")).toList()) {
        String name = classes.relativize(file).toString().replace('/', '.').replace(".class", "");
        if (name.endsWith("package-info")) {
          continue;
        }
        types.add(Class.forName(name, false, WebAuthnCeremonies.class.getClassLoader()));
      }
    }
    return types;
  }

  private static void check(Set<String> leaks, Class<?> owner, String member, Type type) {
    if (type == null) {
      return;
    }
    String name = type.getTypeName();
    for (String prefix : FOREIGN_PREFIXES) {
      if (name.contains(prefix)) {
        leaks.add(owner.getSimpleName() + "." + member + ": " + name);
      }
    }
  }

  private static List<Path> javaFiles(Path root) throws IOException {
    try (Stream<Path> files = Files.walk(root)) {
      return files.filter(f -> f.toString().endsWith(".java")).toList();
    }
  }

  /** The module directory, found from the compiled test classes ({@code target/test-classes}). */
  private static Path moduleDirectory() throws URISyntaxException {
    Path testClasses = Path.of(WebAuthnModuleBoundaryTest.class.getProtectionDomain().getCodeSource().getLocation().toURI());
    Path module = testClasses.getParent().getParent();
    assertTrue(Files.isRegularFile(module.resolve("pom.xml")), "no pom.xml in " + module);
    return module;
  }
}
