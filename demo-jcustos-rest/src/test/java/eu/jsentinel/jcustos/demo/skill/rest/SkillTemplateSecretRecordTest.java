package eu.jsentinel.jcustos.demo.skill.rest;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.lang.reflect.Constructor;
import java.lang.reflect.RecordComponent;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL071 (CWE-532): the skill templates themselves keep the masked {@code toString()} of every
 * record that carries a secret. The guards of the demo modules
 * ({@code SecretBearingRecordToStringGuardTest}) see only the compiled demos; a template that
 * lost its override while its demo kept it would generate projects that print the password into
 * every log line that formats the record.
 *
 * <p>Two checks: every {@code record} declared in a {@code *.java.tmpl} with a secret-bearing
 * component declares {@code toString()} in its body, and the three {@code Credentials.java.tmpl}
 * compile - with the real compiler of the JDK - into a record whose {@code toString()} leaves a
 * synthetic password out. No mocks.
 */
@DisplayName("SL071 - the skill templates keep the masked toString of secret-bearing records")
class SkillTemplateSecretRecordTest {

  /** The component names of the demo guards, in lower case. */
  private static final Set<String> SECRET_NAMES = Set.of(
      "token", "tokenplain", "plaintoken", "secret", "password", "passwordhash",
      "refreshtoken", "accesstoken", "bootstraptoken", "idtoken", "idtokenhint",
      "accesstokenforathash", "privatekey", "clientsecret", "pkceverifier", "codeverifier",
      "proofcompact");

  private static final Pattern RECORD_HEADER =
      Pattern.compile("\\brecord\\s+(\\w+)\\s*(?:<[^>]*>)?\\s*\\(([^)]*)\\)");

  private static final Pattern TO_STRING =
      Pattern.compile("public\\s+String\\s+toString\\s*\\(\\s*\\)");

  private static final List<String> CREDENTIAL_SKILLS =
      List.of("jcustos-rest", "jcustos-standalone", "jcustos-vaadin");

  private static final String PACKAGE = "probe.sl071";

  private static final String MARKER = "s3cret-value-SL071";

  @Test
  @DisplayName("every secret-bearing record of a template declares toString()")
  void everySecretBearingTemplateRecordDeclaresToString() throws IOException {
    Set<String> guarded = new TreeSet<>();
    Set<String> offenders = new TreeSet<>();
    for (Path template : templates()) {
      String source = Files.readString(template);
      Matcher header = RECORD_HEADER.matcher(source);
      while (header.find()) {
        List<String> secrets = secretComponents(header.group(2));
        if (secrets.isEmpty()) {
          continue;
        }
        String name = SkillSources.skillsDirectory().relativize(template) + "#" + header.group(1);
        guarded.add(name);
        if (!TO_STRING.matcher(body(source, header.end())).find()) {
          offenders.add(name + " " + secrets);
        }
      }
    }
    assertEquals(Set.of(), offenders, "template records with a secret keep the generated"
        + " toString() (SL071, CWE-532)");
    for (String skill : CREDENTIAL_SKILLS) {
      assertTrue(guarded.contains(skill + "/references/Credentials.java.tmpl#Credentials"),
          "the naming rule no longer recognises the Credentials of " + skill + ": " + guarded);
    }
  }

  @Test
  @DisplayName("the rendered Credentials templates compile and leave the password out")
  void renderedCredentialsMaskThePassword(@TempDir Path work) throws Exception {
    JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
    assertNotNull(compiler, "the tests run on a JDK with the java.compiler module");
    for (String skill : CREDENTIAL_SKILLS) {
      Path sources = Files.createDirectories(work.resolve(skill).resolve("src")
          .resolve(PACKAGE.replace('.', '/')).resolve("security").resolve("model"));
      Path classes = Files.createDirectories(work.resolve(skill).resolve("classes"));
      Path source = sources.resolve("Credentials.java");
      Files.writeString(source, Files.readString(SkillSources.skillsDirectory().resolve(skill)
          .resolve("references").resolve("Credentials.java.tmpl"))
          .replace("{{BASE_PACKAGE}}", PACKAGE));
      ByteArrayOutputStream diagnostics = new ByteArrayOutputStream();
      int exit = compiler.run(null, diagnostics, diagnostics,
          "-d", classes.toString(), source.toString());
      assertEquals(0, exit, skill + ": " + diagnostics.toString(StandardCharsets.UTF_8));
      try (URLClassLoader loader = new URLClassLoader(new URL[]{classes.toUri().toURL()},
          getClass().getClassLoader())) {
        Class<?> record = loader.loadClass(PACKAGE + ".security.model.Credentials");
        String text = render(record);
        assertFalse(text.contains(MARKER), skill + ": toString() prints the password: " + text);
        assertTrue(text.contains("alice"), skill + ": toString() lost the user name: " + text);
      }
    }
  }

  private static String render(Class<?> record) throws ReflectiveOperationException {
    RecordComponent[] components = record.getRecordComponents();
    Class<?>[] types = new Class<?>[components.length];
    Object[] values = new Object[components.length];
    for (int i = 0; i < components.length; i++) {
      Class<?> type = components[i].getType();
      types[i] = type;
      boolean secret = SECRET_NAMES.contains(components[i].getName().toLowerCase(Locale.ROOT));
      if (type == char[].class) {
        values[i] = (secret ? MARKER : "alice").toCharArray();
      } else {
        values[i] = secret ? MARKER : "alice";
      }
    }
    Constructor<?> canonical = record.getDeclaredConstructor(types);
    return canonical.newInstance(values).toString();
  }

  private static List<String> secretComponents(String header) {
    List<String> secrets = new ArrayList<>();
    for (String component : header.split(",")) {
      String[] words = component.strip().split("\\s+");
      String name = words[words.length - 1];
      if (SECRET_NAMES.contains(name.toLowerCase(Locale.ROOT))) {
        secrets.add(name);
      }
    }
    return secrets;
  }

  /** The record body that follows the header: from its opening brace to the matching one. */
  private static String body(String source, int from) {
    int open = source.indexOf('{', from);
    int depth = 0;
    for (int i = open; i < source.length(); i++) {
      char c = source.charAt(i);
      if (c == '{') {
        depth++;
      } else if (c == '}' && --depth == 0) {
        return source.substring(open, i + 1);
      }
    }
    return source.substring(open);
  }

  private static List<Path> templates() throws IOException {
    try (Stream<Path> walk = Files.walk(SkillSources.skillsDirectory())) {
      return walk.filter(file -> file.getFileName().toString().endsWith(".java.tmpl"))
          .sorted()
          .toList();
    }
  }
}
