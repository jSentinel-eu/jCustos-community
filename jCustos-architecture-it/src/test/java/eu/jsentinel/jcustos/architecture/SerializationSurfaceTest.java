/**
 * Copyright © 2026 Sven Ruppert (contact@sven-ruppert.com)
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
package eu.jsentinel.jcustos.architecture;

import eu.jsentinel.jcustos.authentication.PasswordHash;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.credential.password.pepper.PepperReference;
import eu.jsentinel.jcustos.credential.propagation.TokenCredential;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.Externalizable;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.JarURLConnection;
import java.net.URISyntaxException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The Java-serialisation surface of every library module, checked against the reviewed list
 * {@code docs/security/credentials/standards/serialization-allowlist.txt} (SC184, CWE-502,
 * CWE-1059, CWE-1068).
 *
 * <p>Until 00.86.00 the serialisation policy promised a complete list of six classes and no
 * custom hooks, while the code had grown to dozens of {@code Serializable} classes and two
 * step-up guards with {@code readObject} / {@code writeObject}; its grep recipe searched
 * directories that no longer existed and found nothing. This test replaces the recipe as the
 * review gate: it loads every class of the packages {@code eu.jsentinel.jcustos..} of every
 * library module (with {@code initialize = false}, so no static initialiser runs), records
 * which ones are {@code Serializable} and which serialisation hooks they declare, and requires
 * exactly the allowlist. A new {@code Serializable} class, a new hook or a removed class without
 * a matching change of the allowlist fails the build and names the class.
 *
 * <p>Further checks: no class is {@code Externalizable} or declares
 * {@code serialPersistentFields}; an entry of the shape {@code throwable} is a
 * {@link Throwable} and no other entry is, an entry of the shape {@code jdk-collection} is a JDK
 * map or collection and no other entry is, and an entry of the shape {@code vaadin-component} is
 * a Vaadin component; every field of a {@code Serializable} class whose type is a token
 * credential, a secret value, a password hash, a pepper reference or a {@link JCustosSubject} is
 * {@code transient} (anti-pattern 6 of the policy, checked mechanically). Enums are left out:
 * Java serialises an enum constant by its name and ignores every hook it declares.
 *
 * <p>No mocks: the classes are the real class files of the reactor on this module's test class
 * path, and the expected modules are read from the reactor POM.
 */
@DisplayName("Java-serialisation surface of the library modules (SC184, CWE-502)")
class SerializationSurfaceTest {

  static final Path REACTOR = Path.of("..").toAbsolutePath().normalize();
  static final Path STANDARDS = REACTOR.resolve("docs/security/credentials/standards");
  static final Path ALLOWLIST = STANDARDS.resolve("serialization-allowlist.txt");
  static final Path POLICY = STANDARDS.resolve("serialization-policy.md");

  private static final String PACKAGE_PATH = "eu/jsentinel/jcustos";
  private static final String CLASS_SUFFIX = ".class";
  private static final String BOM_MODULE = "jCustos-bom";
  private static final String DEMO_PREFIX = "demo";
  private static final String TEST_MODULE_SUFFIX = "-it";
  private static final String NO_HOOKS = "-";
  /**
   * Library modules that are checked by their sources instead of their classes, with no
   * serialisation surface allowed at all: {@code LocalOnlyBoundaryTest} (S12) refuses any module
   * that depends on the emergency command, this one included.
   */
  static final Set<String> SOURCE_CHECKED_MODULES = Set.of("jCustos-admin-cli");
  private static final Pattern SERIALIZATION_SOURCE = Pattern.compile(
      "\\b(Serializable|Externalizable|serialPersistentFields|readObject|writeObject"
          + "|readObjectNoData|readResolve|writeReplace|ObjectInputStream|ObjectOutputStream)\\b"
          + "|\\bextends\\s+[\\w.]*(Exception|Error|Throwable)\\b");
  private static final String VAADIN_COMPONENT = "com.vaadin.flow.component.Component";
  private static final Pattern VERSIONED_JAR =
      Pattern.compile("^(.+?)-\\d{2}\\.\\d{2}\\.\\d{2}(?:-SNAPSHOT)?\\.jar$");

  /** The shapes the policy allows; see "The legitimate Serializable shapes" there. */
  enum Shape {
    VAADIN_LISTENER("vaadin-listener"),
    THROWABLE("throwable"),
    VAADIN_COMPONENT("vaadin-component"),
    VAADIN_STATE("vaadin-state"),
    JDK_COLLECTION("jdk-collection");

    final String token;

    Shape(String token) {
      this.token = token;
    }

    static Shape of(String token) {
      for (Shape shape : values()) {
        if (shape.token.equals(token)) {
          return shape;
        }
      }
      return null;
    }
  }

  /** Types whose values must never enter a serialised stream (policy, anti-pattern 6). */
  private static final List<Class<?>> SENSITIVE = List.of(TokenCredential.class,
      SecretValue.class, PasswordHash.class, PepperReference.class, JCustosSubject.class);

  record Entry(String className, String shape, String hooks) {
  }

  private static final Map<String, Path> MODULE_ROOTS = new TreeMap<>();
  private static final Map<String, Class<?>> SURFACE = new TreeMap<>();
  private static final List<String> UNLOADABLE = new ArrayList<>();

  @BeforeAll
  static void scan() throws IOException, URISyntaxException {
    ClassLoader loader = SerializationSurfaceTest.class.getClassLoader();
    Enumeration<URL> roots = loader.getResources(PACKAGE_PATH);
    while (roots.hasMoreElements()) {
      URL root = roots.nextElement();
      for (String className : classNamesUnder(root)) {
        Class<?> type;
        try {
          type = Class.forName(className, false, loader);
        } catch (ClassNotFoundException | LinkageError unloadable) {
          UNLOADABLE.add(className + " (" + unloadable.getClass().getSimpleName() + ")");
          continue;
        }
        if (isOnSurface(type)) {
          SURFACE.put(type.getName(), type);
        }
      }
    }
  }

  @Test
  @DisplayName("every library module of the reactor is on the class path of this test")
  void everyLibraryModuleIsScanned() throws Exception {
    Set<String> expected = new TreeSet<>(libraryModules());
    expected.removeAll(SOURCE_CHECKED_MODULES);
    Set<String> missing = new TreeSet<>(expected);
    missing.removeAll(MODULE_ROOTS.keySet());
    assertTrue(missing.isEmpty(), "library modules whose classes this test does not see - add "
        + "them as test dependencies of jCustos-architecture-it: " + missing);
    Set<String> unexpected = new TreeSet<>(MODULE_ROOTS.keySet());
    unexpected.removeAll(expected);
    assertTrue(unexpected.isEmpty(), "class path roots with eu.jsentinel.jcustos classes that are "
        + "no library module of the reactor: " + unexpected);
  }

  @Test
  @DisplayName("the modules checked by their sources declare no serialisation surface")
  void sourceCheckedModulesHaveNoSurface() throws Exception {
    List<String> problems = new ArrayList<>();
    for (String module : SOURCE_CHECKED_MODULES) {
      assertTrue(libraryModules().contains(module), module + " is no library module any more");
      Path sources = REACTOR.resolve(module).resolve("src/main/java");
      assertTrue(Files.isDirectory(sources), sources + " is missing");
      try (Stream<Path> files = Files.walk(sources)) {
        for (Path file : files.filter(path -> path.toString().endsWith(".java")).toList()) {
          List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
          for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i).strip();
            if (line.startsWith("*") || line.startsWith("/*") || line.startsWith("//")) {
              continue;
            }
            if (SERIALIZATION_SOURCE.matcher(line).find()) {
              problems.add(REACTOR.relativize(file) + ":" + (i + 1) + ": " + line);
            }
          }
        }
      }
    }
    assertTrue(problems.isEmpty(), "serialisation surface in a module this test cannot load; "
        + "review it against the policy and make the module loadable here:\n"
        + String.join("\n", problems));
  }

  @Test
  @DisplayName("every class of the library modules can be loaded")
  void everyClassLoads() {
    assertTrue(UNLOADABLE.isEmpty(), "classes that could not be loaded, so their serialisation "
        + "surface is unknown: " + UNLOADABLE);
  }

  @Test
  @DisplayName("the Serializable classes and their hooks are exactly the reviewed allowlist")
  void surfaceMatchesTheAllowlist() throws IOException {
    Map<String, Entry> listed = allowlist();
    List<String> problems = new ArrayList<>();
    for (Map.Entry<String, Class<?>> found : SURFACE.entrySet()) {
      Entry entry = listed.get(found.getKey());
      String hooks = hooksOf(found.getValue());
      if (entry == null) {
        problems.add("not in the allowlist: " + found.getKey() + " (hooks: " + hooks + ")");
      } else if (!entry.hooks().equals(hooks)) {
        problems.add(found.getKey() + " declares the hooks " + hooks + ", the allowlist says "
            + entry.hooks());
      }
    }
    for (String className : listed.keySet()) {
      if (!SURFACE.containsKey(className)) {
        problems.add("stale allowlist entry, no such Serializable class: " + className);
      }
    }
    assertTrue(problems.isEmpty(), String.join("\n", problems));
  }

  @Test
  @DisplayName("every allowlist entry names one of the permitted shapes, and the shape fits the class")
  void shapesFit() throws IOException, ClassNotFoundException {
    Class<?> component = Class.forName(VAADIN_COMPONENT, false,
        SerializationSurfaceTest.class.getClassLoader());
    List<String> problems = new ArrayList<>();
    for (Entry entry : allowlist().values()) {
      Shape shape = Shape.of(entry.shape());
      Class<?> type = SURFACE.get(entry.className());
      if (shape == null) {
        problems.add(entry.className() + ": unknown shape " + entry.shape());
        continue;
      }
      if (type == null) {
        continue;
      }
      boolean throwable = Throwable.class.isAssignableFrom(type);
      if (throwable != (shape == Shape.THROWABLE)) {
        problems.add(entry.className() + ": shape " + entry.shape() + " but "
            + (throwable ? "" : "not ") + "a Throwable");
      }
      if (shape == Shape.VAADIN_COMPONENT && !component.isAssignableFrom(type)) {
        problems.add(entry.className() + ": shape " + entry.shape() + " but no Vaadin component");
      }
      boolean collection = Map.class.isAssignableFrom(type)
          || Collection.class.isAssignableFrom(type);
      if (collection != (shape == Shape.JDK_COLLECTION)) {
        problems.add(entry.className() + ": shape " + entry.shape() + " but "
            + (collection ? "" : "not ") + "a JDK collection");
      }
    }
    assertTrue(problems.isEmpty(), String.join("\n", problems));
  }

  @Test
  @DisplayName("no class is Externalizable or declares serialPersistentFields")
  void noExternalizableAndNoSerialPersistentFields() {
    List<String> problems = new ArrayList<>();
    for (Class<?> type : SURFACE.values()) {
      if (Externalizable.class.isAssignableFrom(type)) {
        problems.add(type.getName() + " is Externalizable");
      }
      for (Field field : type.getDeclaredFields()) {
        if ("serialPersistentFields".equals(field.getName())) {
          problems.add(type.getName() + " declares serialPersistentFields");
        }
      }
    }
    assertTrue(problems.isEmpty(), String.join("\n", problems));
  }

  @Test
  @DisplayName("a Serializable class keeps tokens, secrets, hashes, pepper references and subjects transient")
  void sensitiveFieldsAreTransient() {
    List<String> problems = new ArrayList<>();
    for (Class<?> type : SURFACE.values()) {
      if (!Serializable.class.isAssignableFrom(type)) {
        continue;
      }
      for (Field field : type.getDeclaredFields()) {
        int modifiers = field.getModifiers();
        if (Modifier.isStatic(modifiers) || Modifier.isTransient(modifiers)) {
          continue;
        }
        Class<?> fieldType = field.getType();
        while (fieldType.isArray()) {
          fieldType = fieldType.getComponentType();
        }
        for (Class<?> sensitive : SENSITIVE) {
          if (sensitive.isAssignableFrom(fieldType)) {
            problems.add(type.getName() + "." + field.getName() + " (" + sensitive.getSimpleName()
                + ") is serialised; declare it transient");
          }
        }
      }
    }
    assertTrue(problems.isEmpty(), String.join("\n", problems));
  }

  @Test
  @DisplayName("the policy points to the allowlist and to this test, and names only paths that exist")
  void policyNamesTheGateAndExistingPaths() throws IOException {
    String policy = Files.readString(POLICY, StandardCharsets.UTF_8);
    assertTrue(policy.contains(ALLOWLIST.getFileName().toString()),
        "the policy must link the allowlist");
    assertTrue(policy.contains(SerializationSurfaceTest.class.getSimpleName()),
        "the policy must name the test that enforces it");
    for (String legacy : List.of("jSentinel-", "com.svenruppert.jsentinel", "JSentinelSubject")) {
      assertFalse(policy.contains(legacy), "the policy still names " + legacy);
    }
    Matcher globs = Pattern.compile("(jCustos-\\*|demo-\\*)/src/main/java").matcher(policy);
    int checked = 0;
    while (globs.find()) {
      String prefix = globs.group(1).replace("*", "");
      try (DirectoryStream<Path> modules = Files.newDirectoryStream(REACTOR, prefix + "*")) {
        boolean any = false;
        for (Path module : modules) {
          any |= Files.isDirectory(module.resolve("src/main/java"));
        }
        assertTrue(any, "the policy's recipe searches " + globs.group() + ", which matches nothing");
      }
      checked++;
    }
    assertTrue(checked > 0, "the policy's recipe names no module glob");
  }

  /** {@code Serializable} (enums aside) or declaring a serialisation hook. */
  private static boolean isOnSurface(Class<?> type) {
    if (type.isEnum() || (type.getSuperclass() != null && type.getSuperclass().isEnum())) {
      return false;
    }
    return Serializable.class.isAssignableFrom(type) || !NO_HOOKS.equals(hooksOf(type));
  }

  /** The serialisation hooks the class itself declares, sorted, or {@code -}. */
  static String hooksOf(Class<?> type) {
    Set<String> hooks = new TreeSet<>();
    for (Method method : type.getDeclaredMethods()) {
      Class<?>[] parameters = method.getParameterTypes();
      switch (method.getName()) {
        case "readObject" -> {
          if (parameters.length == 1 && parameters[0] == ObjectInputStream.class) {
            hooks.add("readObject");
          }
        }
        case "writeObject" -> {
          if (parameters.length == 1 && parameters[0] == ObjectOutputStream.class) {
            hooks.add("writeObject");
          }
        }
        case "readObjectNoData", "readResolve", "writeReplace" -> {
          if (parameters.length == 0) {
            hooks.add(method.getName());
          }
        }
        default -> {
          // not a serialisation hook
        }
      }
    }
    return hooks.isEmpty() ? NO_HOOKS : String.join(",", hooks);
  }

  /** The allowlist: one class per line, {@code <binary name> <shape> <hooks>}. */
  static Map<String, Entry> allowlist() throws IOException {
    Map<String, Entry> entries = new TreeMap<>();
    List<String> lines = Files.readAllLines(ALLOWLIST, StandardCharsets.UTF_8);
    for (int i = 0; i < lines.size(); i++) {
      String line = lines.get(i).strip();
      if (line.isEmpty() || line.startsWith("#")) {
        continue;
      }
      String[] parts = line.split("\\s+");
      assertEquals(3, parts.length, ALLOWLIST.getFileName() + ":" + (i + 1)
          + ": expected '<class> <shape> <hooks>', was: " + line);
      Entry previous = entries.put(parts[0], new Entry(parts[0], parts[1], parts[2]));
      assertEquals(null, previous, ALLOWLIST.getFileName() + ":" + (i + 1) + ": "
          + parts[0] + " is listed twice");
    }
    return Collections.unmodifiableMap(entries);
  }

  /** The library modules: neither {@code demo*} nor {@code *-it}, and not the BOM. */
  static List<String> libraryModules() throws Exception {
    DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
    factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    factory.setNamespaceAware(true);
    Element project = factory.newDocumentBuilder().parse(REACTOR.resolve("pom.xml").toFile())
        .getDocumentElement();
    NodeList modules = project.getElementsByTagNameNS("*", "module");
    List<String> libraries = new ArrayList<>();
    for (int i = 0; i < modules.getLength(); i++) {
      String module = modules.item(i).getTextContent().strip();
      if (!module.startsWith(DEMO_PREFIX) && !module.endsWith(TEST_MODULE_SUFFIX)
          && !BOM_MODULE.equals(module)) {
        libraries.add(module);
      }
    }
    return libraries;
  }

  /** Binary class names under one class path root; records the module the root belongs to. */
  private static List<String> classNamesUnder(URL packageUrl) throws IOException, URISyntaxException {
    List<String> names = new ArrayList<>();
    if ("jar".equals(packageUrl.getProtocol())) {
      JarURLConnection connection = (JarURLConnection) packageUrl.openConnection();
      connection.setUseCaches(false);
      try (JarFile jar = connection.getJarFile()) {
        Path jarPath = Path.of(jar.getName());
        Matcher versioned = VERSIONED_JAR.matcher(jarPath.getFileName().toString());
        MODULE_ROOTS.put(versioned.matches() ? versioned.group(1)
            : jarPath.getFileName().toString(), jarPath);
        for (Enumeration<JarEntry> entries = jar.entries(); entries.hasMoreElements(); ) {
          String entry = entries.nextElement().getName();
          if (entry.startsWith(PACKAGE_PATH + "/") && isClassFile(entry)) {
            names.add(binaryName(entry));
          }
        }
      }
      return names;
    }
    Path packageDir = Path.of(packageUrl.toURI());
    Path root = packageDir.getParent().getParent().getParent();
    if (root.getFileName().toString().equals("test-classes")) {
      // this module's own tests
      return names;
    }
    MODULE_ROOTS.put(root.getParent().getParent().getFileName().toString(), root);
    try (Stream<Path> files = Files.walk(packageDir)) {
      files.filter(Files::isRegularFile)
          .map(file -> root.relativize(file).toString().replace('\\', '/'))
          .filter(SerializationSurfaceTest::isClassFile)
          .forEach(file -> names.add(binaryName(file)));
    }
    return names;
  }

  private static boolean isClassFile(String path) {
    return path.endsWith(CLASS_SUFFIX) && !path.endsWith("module-info.class")
        && !path.endsWith("package-info.class");
  }

  private static String binaryName(String path) {
    return path.substring(0, path.length() - CLASS_SUFFIX.length()).replace('/', '.');
  }
}
