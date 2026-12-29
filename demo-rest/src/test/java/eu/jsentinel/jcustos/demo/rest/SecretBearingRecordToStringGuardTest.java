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
package eu.jsentinel.jcustos.demo.rest;

import eu.jsentinel.jcustos.demo.rest.domain.DemoUser;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.classfile.MethodModel;
import java.lang.classfile.instruction.InvokeDynamicInstruction;
import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.RecordComponent;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Structural guard for SC118 (CWE-532, CWE-312) in {@code demo-rest}, the demo copy of the guard
 * of the library modules (JS-SEC-127 / JS-SEC-088, SA27): a record that carries a secret in a
 * component - a password, a token, or a password hash - must not rely on the compiler-generated
 * {@code toString()}, which prints every component into any log line or exception message that
 * stringifies the record. Code copied from this demo, or generated from the skill templates,
 * would otherwise teach the pattern the library forbids itself.
 *
 * <p>The reference is {@code eu.jsentinel.jcustos.boundary.SecretBearingRecordToStringGuardTest}
 * in {@code jCustos-core}; the naming rule below is kept identical to the library copies, plus
 * {@code passwordhash} - a module cannot see another module's test classes. The test walks the
 * compiled main classes of this module, so a record added later is covered without anyone
 * remembering this test. A component counts as secret-bearing when its name is one of
 * {@link #SECRET_NAMES}, or one of {@link #PACKAGE_NAMES} in the packages listed there. A
 * component whose type is a class of jCustos with a written {@code toString()} masks itself and
 * is not a leak.</p>
 *
 * @since 00.87.00
 */
@DisplayName("SC118 — secret-bearing records of demo-rest override toString")
class SecretBearingRecordToStringGuardTest {

  /** Component names (lower case) that hold a secret, in every package. */
  private static final Set<String> SECRET_NAMES = Set.of(
      "token", "tokenplain", "plaintoken", "secret", "password", "passwordhash",
      "refreshtoken", "accesstoken", "bootstraptoken", "idtoken", "idtokenhint",
      "accesstokenforathash", "privatekey", "clientsecret", "pkceverifier", "codeverifier",
      "proofcompact");

  /**
   * Further secret names in the packages (and sub-packages) given: the token itself in a
   * {@code value}, the authorisation code, and the body of a token-endpoint response.
   */
  private static final Map<String, Set<String>> PACKAGE_NAMES = Map.of(
      "eu.jsentinel.jcustos.authentication", Set.of("value"),
      "eu.jsentinel.jcustos.credential", Set.of("value"),
      "eu.jsentinel.jcustos.accountlifecycle", Set.of("value"),
      "eu.jsentinel.jcustos.bootstrap", Set.of("value"),
      "eu.jsentinel.jcustos.oauth2", Set.of("code", "codeforchash", "body"),
      "eu.jsentinel.jcustos.oidc", Set.of("code", "codeforchash"),
      "eu.jsentinel.jcustos.propagation", Set.of("body"));

  /** The secret-bearing records this module is known to have; the rule must recognise them. */
  private static final List<String> KNOWN = List.of("eu.jsentinel.jcustos.demo.rest.domain.DemoUser",
      "eu.jsentinel.jcustos.demo.rest.server.DemoAuthenticationService$Credentials");

  private static final String JCUSTOS_PACKAGE = "eu.jsentinel.jcustos";

  /** A synthetic secret; no toString() of this module may print it. */
  private static final String MARKER = "s3cret-value-SC118";

  /** The value of a component that holds no secret; it may appear in the output. */
  private static final String FILLER = "synthetic-name";

  private record Plain(String token) {
  }

  private record PlainHash(String passwordHash) {
  }

  private record Masked(String token) {
    @Override
    public String toString() {
      return "Masked[token=***]";
    }
  }

  @Test
  @DisplayName("the detector tells a generated toString from a written one")
  void detectorSelfCheck() throws Exception {
    assertTrue(hasGeneratedToString(Plain.class));
    assertTrue(hasGeneratedToString(PlainHash.class));
    assertFalse(hasGeneratedToString(Masked.class));
    assertEquals(List.of("token"), secretComponents(Plain.class));
    assertEquals(List.of("passwordHash"), secretComponents(PlainHash.class));
    assertFalse(masksItself(String.class));
    assertFalse(masksItself(char[].class));
    // the behavioural check catches a generated toString as well
    assertTrue(render(PlainHash.class).contains(MARKER));
    assertFalse(render(Masked.class).contains(MARKER));
  }

  @Test
  @DisplayName("no record with a secret-bearing component keeps the generated toString")
  void secretBearingRecordsOverrideToString() throws Exception {
    Set<String> offenders = new TreeSet<>();
    Set<String> guarded = new TreeSet<>();
    for (Class<?> record : records()) {
      List<String> secrets = secretComponents(record);
      if (secrets.isEmpty()) {
        continue;
      }
      guarded.add(record.getName());
      if (hasGeneratedToString(record)) {
        offenders.add(record.getName() + " " + secrets);
      }
    }
    assertTrue(offenders.isEmpty(),
        "records with a secret-bearing component must override toString() and mask it "
            + "(JS-SEC-127, SC118, CWE-532): " + offenders);
    // Self-check of the naming rule: the known secret-bearing records are recognised.
    for (String known : KNOWN) {
      assertTrue(guarded.contains(known),
          "the naming rule no longer recognises " + known + ": " + guarded);
    }
  }

  @Test
  @DisplayName("the toString() of every secret-bearing record leaves the secret out")
  void secretBearingRecordsDoNotPrintTheSecret() throws Exception {
    Set<String> leaking = new TreeSet<>();
    Set<String> rendered = new TreeSet<>();
    for (Class<?> record : records()) {
      if (secretComponents(record).isEmpty()) {
        continue;
      }
      String text = render(record);
      rendered.add(record.getName());
      if (text.contains(MARKER)) {
        leaking.add(record.getName() + ": " + text);
      }
    }
    assertTrue(leaking.isEmpty(), "toString() prints the secret: " + leaking);
    assertTrue(rendered.containsAll(KNOWN), "not every known record was rendered: " + rendered);
  }

  /**
   * Builds {@code record} through its canonical constructor - every secret component set to
   * {@link #MARKER}, every other {@code String} component to {@link #FILLER} (a compact
   * constructor may refuse {@code null}), every other component {@code null} or the zero value
   * of a primitive - and returns its {@code toString()}.
   */
  private static String render(Class<?> record) throws ReflectiveOperationException {
    RecordComponent[] components = record.getRecordComponents();
    Class<?>[] types = new Class<?>[components.length];
    Object[] values = new Object[components.length];
    for (int i = 0; i < components.length; i++) {
      Class<?> type = components[i].getType();
      types[i] = type;
      boolean secret = SECRET_NAMES.contains(components[i].getName().toLowerCase(Locale.ROOT));
      values[i] = secret && type == String.class ? MARKER
          : secret && type == char[].class ? MARKER.toCharArray()
          : type == String.class ? FILLER
          : zeroValue(type);
    }
    Constructor<?> canonical = record.getDeclaredConstructor(types);
    canonical.setAccessible(true);
    try {
      return canonical.newInstance(values).toString();
    } catch (InvocationTargetException refused) {
      throw new IllegalStateException(record.getName() + " cannot be built with "
          + "null components; extend the guard for it", refused.getCause());
    }
  }

  private static Object zeroValue(Class<?> type) {
    if (!type.isPrimitive()) {
      return null;
    }
    if (type == boolean.class) {
      return false;
    }
    if (type == char.class) {
      return '\0';
    }
    if (type == long.class) {
      return 0L;
    }
    if (type == double.class) {
      return 0d;
    }
    if (type == float.class) {
      return 0f;
    }
    if (type == byte.class) {
      return (byte) 0;
    }
    if (type == short.class) {
      return (short) 0;
    }
    return 0;
  }

  private static List<Class<?>> records() throws IOException, URISyntaxException {
    Path classes = mainClasses();
    List<Class<?>> records = new ArrayList<>();
    int classFiles = recordsUnder(classes, records);
    // Self-check: the walk saw this module's classes and its records.
    assertTrue(classFiles > 0, "no class files under " + classes);
    assertTrue(records.size() >= KNOWN.size(),
        "expected the record types of demo-rest under " + classes + ", found " + records);
    return records;
  }

  private static List<String> secretComponents(Class<?> record) {
    Set<String> packageNames = new TreeSet<>();
    PACKAGE_NAMES.forEach((pkg, names) -> {
      if (record.getPackageName().equals(pkg) || record.getPackageName().startsWith(pkg + ".")) {
        packageNames.addAll(names);
      }
    });
    List<String> found = new ArrayList<>();
    for (RecordComponent component : record.getRecordComponents()) {
      String name = component.getName().toLowerCase(Locale.ROOT);
      if ((SECRET_NAMES.contains(name) || packageNames.contains(name))
          && !masksItself(component.getType())) {
        found.add(component.getName());
      }
    }
    return found;
  }

  /** Whether {@code type} is a jCustos class with a written {@code toString()}. */
  private static boolean masksItself(Class<?> type) {
    if (type.isPrimitive() || type.isArray() || !type.getPackageName().startsWith(JCUSTOS_PACKAGE)) {
      return false;
    }
    try {
      return type.isRecord() ? !hasGeneratedToString(type) : declaresToString(type);
    } catch (IOException e) {
      throw new IllegalStateException("cannot read " + type.getName(), e);
    }
  }

  private static boolean declaresToString(Class<?> type) {
    try {
      type.getDeclaredMethod("toString");
      return true;
    } catch (NoSuchMethodException inherited) {
      return false;
    }
  }

  /** Root of the compiled main classes of this module, located through a main class. */
  private static Path mainClasses() throws URISyntaxException {
    Path location = Path.of(
        DemoUser.class.getProtectionDomain().getCodeSource().getLocation().toURI());
    assertTrue(Files.isDirectory(location),
        "the guard walks a class directory; the module is on the class path as " + location);
    return location;
  }

  /** Adds the records under {@code classes} to {@code records}; returns the number of class files. */
  private static int recordsUnder(Path classes, List<Class<?>> records) throws IOException {
    ClassLoader loader = DemoUser.class.getClassLoader();
    int seen = 0;
    try (Stream<Path> files = Files.walk(classes)) {
      for (Path file : (Iterable<Path>) files.filter(f -> f.toString().endsWith(".class"))::iterator) {
        String relative = classes.relativize(file).toString();
        if (relative.endsWith("module-info.class") || relative.endsWith("package-info.class")) {
          continue;
        }
        seen++;
        String name = relative.substring(0, relative.length() - ".class".length())
            .replace(file.getFileSystem().getSeparator(), ".");
        try {
          Class<?> type = Class.forName(name, false, loader);
          if (type.isRecord()) {
            records.add(type);
          }
        } catch (ClassNotFoundException | LinkageError unloadable) {
          throw new IllegalStateException("cannot load " + name, unloadable);
        }
      }
    }
    return seen;
  }

  /**
   * A record's implicit {@code toString()} is compiled to an {@code invokedynamic} call of
   * {@code java.lang.runtime.ObjectMethods.bootstrap}; a written one is not.
   */
  private static boolean hasGeneratedToString(Class<?> record) throws IOException {
    String resource = record.getName().replace('.', '/') + ".class";
    byte[] bytes;
    try (var in = record.getClassLoader().getResourceAsStream(resource)) {
      assertTrue(in != null, "class file not found: " + resource);
      bytes = in.readAllBytes();
    }
    ClassModel model = ClassFile.of().parse(bytes);
    for (MethodModel method : model.methods()) {
      if (method.methodName().equalsString("toString")
          && method.methodType().equalsString("()Ljava/lang/String;")) {
        return method.code().map(code -> code.elementStream().anyMatch(
            element -> element instanceof InvokeDynamicInstruction indy
                && indy.bootstrapMethod().owner().descriptorString()
                    .equals("Ljava/lang/runtime/ObjectMethods;"))).orElse(false);
      }
    }
    throw new IllegalStateException("record without toString(): " + record.getName());
  }
}
