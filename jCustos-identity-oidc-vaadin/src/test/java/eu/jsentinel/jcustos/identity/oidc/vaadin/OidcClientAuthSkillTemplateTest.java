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

import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.io.TempDir;

import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;
import java.io.File;
import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.URL;
import java.net.URLClassLoader;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.UnaryOperator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB36 (CWE-798, CWE-540): the {@code jcustos-vaadin-oidc} skill no longer writes the client
 * secret of a confidential client into the generated {@code OidcClients.java}. The templates
 * are rendered with fixed slots, compiled with {@code javax.tools.JavaCompiler} against this
 * module's real class path and loaded in a child class loader; only the generated
 * {@code OidcClientAuth.clientAuth(...)} is called, never the {@code OidcClients} constructor
 * with its discovery. The confidential variant reads the secret at run time from an owner-only
 * file or the environment and fails closed; the public variant yields
 * {@code NoneAuthentication}. A repository check keeps secret slots out of every skill.
 * RF11: the directory layout of a Kubernetes secret volume (each key a symbolic link into
 * {@code ..data/}) is reproduced; naming a key is refused, the documented init-container copy
 * is accepted, and no document recommends mounting the volume directly any more. The owner
 * check of a process whose uid has no user database entry ({@code user.name} is {@code ?}) is
 * run in a fresh JVM: it accepts the copy with a writable {@code java.io.tmpdir} and refuses it
 * without one, which is the precondition the recipe documents. Apart from the documentation
 * check these RF11 cases characterise unchanged behaviour; they pass before and after RF11.
 * No mocking framework: real files, a real compiler, real jCustos types.
 */
@DisplayName("SB36 — the OIDC skill loads the client secret at run time and never renders it into source")
class OidcClientAuthSkillTemplateTest {

  private static final Path SKILLS = Path.of("docs", "skills", "claude");
  private static final String SKILL = "jcustos-vaadin-oidc";
  private static final String BASE_PACKAGE = "com.acme.sb36";
  private static final String APP_PREFIX = "sb36";
  private static final String CLIENT_ID = "my-vaadin-rp";
  private static final String SECRET_FILE_PROPERTY = APP_PREFIX + ".oidc.client-secret-file";
  private static final String SYNTHETIC_SECRET = "synthetic-test-secret-0001";
  private static final int MAX_SECRET_FILE_BYTES = 4_096;
  private static final String KUBERNETES_KEY = "client-secret";

  private static final UnaryOperator<String> UNSET = name -> null;

  @Nested
  @TestInstance(TestInstance.Lifecycle.PER_CLASS)
  @DisplayName("confidential client")
  class Confidential {

    private Path out;
    private URLClassLoader loader;

    @BeforeAll
    void render() throws IOException {
      out = Files.createTempDirectory("sb36-confidential-");
      loader = renderAndCompile("confidential", out);
    }

    @AfterAll
    void close() throws IOException {
      loader.close();
      deleteTree(out);
    }

    @Test
    @DisplayName("no property and no variable: IllegalStateException naming the property, never a value")
    void nothingConfigured_failsClosed() {
      IllegalStateException refused = refusal(loader, UNSET, UNSET);

      String message = refused.getMessage();
      assertTrue(message.contains(SECRET_FILE_PROPERTY), message);
      assertTrue(message.contains("OIDC_CLIENT_SECRET_FILE"), message);
      assertTrue(message.contains("OIDC_CLIENT_SECRET"), message);
      assertFalse(message.contains(SYNTHETIC_SECRET), message);
    }

    @Test
    @DisplayName("clientAuth() reads the real system property and an owner-only file")
    void systemProperty_ownerOnlyFile(@TempDir Path dir) throws Exception {
      assumePosix();
      Path file = secretFile(dir, SYNTHETIC_SECRET + "\n", "rw-------");
      String before = System.getProperty(SECRET_FILE_PROPERTY);
      System.setProperty(SECRET_FILE_PROPERTY, file.toString());
      try {
        Method noArg = method(loader, "clientAuth");
        ClientAuthentication auth = (ClientAuthentication) noArg.invoke(null);
        assertSecret(auth);
      } finally {
        if (before == null) {
          System.clearProperty(SECRET_FILE_PROPERTY);
        } else {
          System.setProperty(SECRET_FILE_PROPERTY, before);
        }
      }
    }

    @Test
    @DisplayName("the file named by OIDC_CLIENT_SECRET_FILE is read when the property is unset; CRLF is stripped")
    void environmentFile(@TempDir Path dir) throws Exception {
      assumePosix();
      Path file = secretFile(dir, SYNTHETIC_SECRET + "\r\n", "rw-------");
      assertSecret(clientAuth(loader, UNSET, env("OIDC_CLIENT_SECRET_FILE", file.toString())));
    }

    @Test
    @DisplayName("OIDC_CLIENT_SECRET is the fallback when no file is named")
    void environmentValue() throws Exception {
      assertSecret(clientAuth(loader, UNSET, env("OIDC_CLIENT_SECRET", SYNTHETIC_SECRET)));
    }

    @Test
    @DisplayName("an empty OIDC_CLIENT_SECRET is refused, not used as an empty secret")
    void emptyEnvironmentValue_refused() {
      refusal(loader, UNSET, env("OIDC_CLIENT_SECRET", ""));
    }

    @Test
    @DisplayName("a file readable by group or others (rw-r--r--) is refused")
    void groupReadableFile_refused(@TempDir Path dir) throws IOException {
      assumePosix();
      Path file = secretFile(dir, SYNTHETIC_SECRET, "rw-r--r--");
      IllegalStateException refused = refusal(loader, property(file), UNSET);
      assertTrue(refused.getMessage().contains("rw-r--r--"), refused.getMessage());
      assertFalse(refused.getMessage().contains(SYNTHETIC_SECRET), refused.getMessage());
    }

    @Test
    @DisplayName("a symbolic link to an owner-only file is refused")
    void symbolicLink_refused(@TempDir Path dir) throws IOException {
      assumePosix();
      Path target = secretFile(dir, SYNTHETIC_SECRET, "rw-------");
      Path link = Files.createSymbolicLink(dir.resolve("link-to-secret"), target);
      IllegalStateException refused = refusal(loader, property(link), UNSET);
      assertFalse(refused.getMessage().contains(SYNTHETIC_SECRET), refused.getMessage());
    }

    @Test
    @DisplayName("an empty file is refused")
    void emptyFile_refused(@TempDir Path dir) throws IOException {
      assumePosix();
      refusal(loader, property(secretFile(dir, "", "rw-------")), UNSET);
    }

    @Test
    @DisplayName("a file holding only a line break is refused")
    void lineBreakOnly_refused(@TempDir Path dir) throws IOException {
      assumePosix();
      refusal(loader, property(secretFile(dir, "\n", "rw-------")), UNSET);
    }

    @Test
    @DisplayName("a file larger than 4096 bytes is refused")
    void oversizedFile_refused(@TempDir Path dir) throws IOException {
      assumePosix();
      String oversized = "x".repeat(MAX_SECRET_FILE_BYTES + 1);
      IllegalStateException refused =
          refusal(loader, property(secretFile(dir, oversized, "rw-------")), UNSET);
      assertTrue(refused.getMessage().contains(String.valueOf(MAX_SECRET_FILE_BYTES)),
          refused.getMessage());
    }

    @Test
    @DisplayName("a file of exactly 4096 bytes is accepted")
    void maximumFile_accepted(@TempDir Path dir) throws Exception {
      assumePosix();
      String maximum = "y".repeat(MAX_SECRET_FILE_BYTES);
      ClientAuthentication auth =
          clientAuth(loader, property(secretFile(dir, maximum, "rw-------")), UNSET);
      ClientAuthentication.ClientSecretBasic basic =
          assertInstanceOf(ClientAuthentication.ClientSecretBasic.class, auth);
      assertEquals(MAX_SECRET_FILE_BYTES, basic.secret().length());
    }

    @Test
    @DisplayName("a missing file is refused")
    void missingFile_refused(@TempDir Path dir) {
      refusal(loader, property(dir.resolve("absent")), UNSET);
    }

    @Test
    @DisplayName("the property wins over OIDC_CLIENT_SECRET, and a refused file does not fall back to it")
    void refusedFile_doesNotFallBackToEnvironment(@TempDir Path dir) throws IOException {
      assumePosix();
      Path file = secretFile(dir, SYNTHETIC_SECRET, "rw-rw-rw-");
      refusal(loader, property(file), env("OIDC_CLIENT_SECRET", "other-secret"));
    }

    @Test
    @DisplayName("RF11 — the key of a Kubernetes secret volume (a link into ..data/) is refused, even with mode 0600")
    void kubernetesSecretVolume_keyLink_refused(@TempDir Path dir) throws IOException {
      assumePosix();
      Path mount = kubernetesSecretVolume(dir.resolve("secret"), "rw-------");
      assertTrue(Files.isSymbolicLink(mount.resolve(KUBERNETES_KEY)));
      refusal(loader, property(mount.resolve(KUBERNETES_KEY)), UNSET);
    }

    @Test
    @DisplayName("RF11 — ..data/client-secret of a Kubernetes secret volume with the default mode 0644 is refused")
    void kubernetesSecretVolume_dataPathDefaultMode_refused(@TempDir Path dir) throws IOException {
      assumePosix();
      Path mount = kubernetesSecretVolume(dir.resolve("secret"), "rw-r--r--");
      IllegalStateException refused =
          refusal(loader, property(mount.resolve("..data").resolve(KUBERNETES_KEY)), UNSET);
      assertTrue(refused.getMessage().contains("rw-r--r--"), refused.getMessage());
    }

    @Test
    @DisplayName("RF11 — the documented recipe: an init-container copy into an owner-only directory of an emptyDir is read")
    void kubernetesRecipe_copiedSecret_accepted(@TempDir Path dir) throws Exception {
      assumePosix();
      // secret volume with defaultMode 0440, readable through fsGroup
      Path mount = kubernetesSecretVolume(dir.resolve("secret"), "r--r-----");
      Path copy = initContainerCopy(mount, dir.resolve("oidc"));
      assertFalse(Files.isSymbolicLink(copy), "cp follows the link and writes a plain file");

      assertSecret(clientAuth(loader, UNSET, env("OIDC_CLIENT_SECRET_FILE", copy.toString())));
    }

    @Test
    @DisplayName("RF11 — without a user database entry for the uid, the copy is read when java.io.tmpdir is writable")
    void noPasswdEntry_writableTmpdir_accepted(@TempDir Path dir) throws Exception {
      assumePosix();
      Path copy = recipeCopy(dir);
      Path tmp = Files.createDirectory(dir.resolve("tmp"),
          PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));

      String result = clientAuthInFreshJvm(out, copy, tmp);
      assertEquals("accepted " + SYNTHETIC_SECRET.length(), result);
    }

    @Test
    @DisplayName("RF11 — without a user database entry for the uid and a read-only java.io.tmpdir, the copy is refused (documented precondition)")
    void noPasswdEntry_readOnlyTmpdir_refused(@TempDir Path dir) throws Exception {
      assumePosix();
      Path copy = recipeCopy(dir);
      Path tmp = Files.createDirectory(dir.resolve("tmp"),
          PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("r-x------")));
      Assumptions.assumeFalse(Files.isWritable(tmp), "a read-only directory (not running as root)");
      try {
        String result = clientAuthInFreshJvm(out, copy, tmp);
        assertTrue(result.startsWith("refused "), result);
        assertTrue(result.contains("cannot be read"), result);
        assertFalse(result.contains(SYNTHETIC_SECRET), result);
      } finally {
        Files.setPosixFilePermissions(tmp, PosixFilePermissions.fromString("rwx------"));
      }
    }

    @Test
    @DisplayName("no class file and no rendered source contains the secret")
    void classFiles_doNotContainTheSecret(@TempDir Path dir) throws Exception {
      assumePosix();
      assertSecret(clientAuth(loader, property(secretFile(dir, SYNTHETIC_SECRET, "rw-------")),
          UNSET));
      byte[] needle = SYNTHETIC_SECRET.getBytes(StandardCharsets.UTF_8);
      try (Stream<Path> files = Files.walk(out)) {
        for (Path file : files.filter(Files::isRegularFile).toList()) {
          assertFalse(contains(Files.readAllBytes(file), needle),
              "the secret must not be part of " + out.relativize(file));
        }
      }
      assertTrue(Files.isRegularFile(classFile(out, "OidcClients")));
      assertTrue(Files.isRegularFile(classFile(out, "OidcClientAuth")));
    }

    @Test
    @DisplayName("OidcClients exposes one shared clientAuthentication(), and clientAuth() is not public")
    void clientAuthentication_isEvaluatedOnceAndNotPublic() throws Exception {
      Class<?> clients = loader.loadClass(BASE_PACKAGE + ".security.oidc.OidcClients");
      Method accessor = clients.getMethod("clientAuthentication");
      assertFalse(Modifier.isStatic(accessor.getModifiers()), "an instance accessor");
      assertTrue(Arrays.stream(clients.getDeclaredMethods())
              .noneMatch(m -> m.getName().equals("clientAuth")),
          "the former public static OidcClients.clientAuth() is gone");
      Class<?> auth = loader.loadClass(BASE_PACKAGE + ".security.oidc.OidcClientAuth");
      assertFalse(Modifier.isPublic(auth.getModifiers()), "OidcClientAuth is package-private");
      for (Method method : auth.getDeclaredMethods()) {
        assertFalse(Modifier.isPublic(method.getModifiers()), method.toString());
      }
    }
  }

  @Nested
  @TestInstance(TestInstance.Lifecycle.PER_CLASS)
  @DisplayName("public client")
  class Public {

    private Path out;
    private URLClassLoader loader;

    @BeforeAll
    void render() throws IOException {
      out = Files.createTempDirectory("sb36-public-");
      loader = renderAndCompile("public", out);
    }

    @AfterAll
    void close() throws IOException {
      loader.close();
      deleteTree(out);
    }

    @Test
    @DisplayName("clientAuth() is NoneAuthentication with the client id, without property or variable")
    void noneAuthentication() throws Exception {
      ClientAuthentication auth = (ClientAuthentication) method(loader, "clientAuth").invoke(null);
      ClientAuthentication.NoneAuthentication none =
          assertInstanceOf(ClientAuthentication.NoneAuthentication.class, auth);
      assertEquals(CLIENT_ID, none.clientId());
    }

    @Test
    @DisplayName("ER54: the shared HTTP client of OidcClients has a connect timeout and follows no redirect")
    void httpClient_hasConnectTimeout() throws Exception {
      Class<?> clients = Class.forName(BASE_PACKAGE + ".security.oidc.OidcClients", true, loader);
      Field field = clients.getDeclaredField("HTTP");
      field.setAccessible(true);
      HttpClient http = (HttpClient) field.get(null);
      assertTrue(http.connectTimeout().isPresent(), "the rendered client must bound the connect");
      assertEquals(HttpClient.Redirect.NEVER, http.followRedirects());
    }
  }

  @Nested
  @DisplayName("repository check over every skill")
  class Repository {

    @Test
    @DisplayName("no template renders a secret literal, no file has a {{CLIENT_SECRET}} slot")
    void noSecretSlots() throws IOException {
      Path skills = skillsRoot();
      List<String> offences = new ArrayList<>();
      try (Stream<Path> files = Files.walk(skills)) {
        for (Path file : files.filter(Files::isRegularFile).toList()) {
          String name = file.getFileName().toString();
          if (!name.endsWith(".tmpl") && !name.endsWith(".md")) {
            continue;
          }
          String text = Files.readString(file);
          if (text.contains("{{CLIENT_SECRET}}")) {
            offences.add(skills.relativize(file) + ": {{CLIENT_SECRET}}");
          }
          if (name.endsWith(".tmpl")
              && Pattern.compile("SecretValue\\.ofString\\(\\s*\"\\{\\{").matcher(text).find()) {
            offences.add(skills.relativize(file) + ": SecretValue.ofString(\"{{");
          }
        }
      }
      assertEquals(List.of(), offences);
    }

    @Test
    @DisplayName("no SKILL.md tells the agent to ask for a secret")
    void noSkillAsksForASecret() throws IOException {
      Path skills = skillsRoot();
      Pattern asksForSecret = Pattern.compile("(?i)\\bask\\b.*\\bsecret\\b|\\bsecret\\b.*\\bask\\b");
      Pattern secretSlotRow = Pattern.compile("(?i)^\\|\\s*\\*\\*[^|]*secret[^|]*\\*\\*\\s*\\|");
      List<String> offences = new ArrayList<>();
      try (Stream<Path> files = Files.walk(skills)) {
        for (Path file : files.filter(f -> f.getFileName().toString().equals("SKILL.md")).toList()) {
          List<String> lines = Files.readAllLines(file);
          for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            boolean asks = asksForSecret.matcher(line).find()
                && !line.toLowerCase(java.util.Locale.ROOT).contains("never ask");
            if (asks || secretSlotRow.matcher(line).find()) {
              offences.add(skills.relativize(file) + ":" + (i + 1) + ": " + line.strip());
            }
          }
        }
      }
      assertEquals(List.of(), offences);
      String oidcSkill = Files.readString(skills.resolve(SKILL).resolve("SKILL.md"));
      assertTrue(oidcSkill.contains("Never ask for the client secret and never write it into a "
          + "generated file"), "the OIDC skill instructs the agent explicitly");
    }
    @Test
    @DisplayName("RF11 — no document recommends naming a Kubernetes secret volume; the copy recipe is documented")
    void kubernetesSecretVolume_notRecommended() throws IOException {
      Path skills = skillsRoot();
      Path repository = skills.getParent().getParent().getParent();
      Path skill = skills.resolve(SKILL);
      List<Path> documents = List.of(
          skill.resolve("references").resolve("OidcClientAuth.confidential.java.tmpl"),
          skill.resolve("SKILL.md"),
          repository.resolve("FEATURES.md"),
          repository.resolve("docs").resolve("dx").resolve("5-minute-setup-oidc.md"));
      Pattern recommendsVolume = Pattern.compile(
          "(?i)kubernetes or docker secret|kubernetes[^.;]*secret mounted as a file");
      List<String> offences = new ArrayList<>();
      for (Path document : documents) {
        String text = Files.readString(document)
            .replaceAll("(?m)^\\s*\\*\\s?", "")
            .replaceAll("\\s+", " ");
        Matcher recommends = recommendsVolume.matcher(text);
        if (recommends.find()) {
          offences.add(repository.relativize(document) + ": " + recommends.group());
        }
        if (!text.contains("emptyDir")) {
          offences.add(repository.relativize(document) + ": no emptyDir copy recipe");
        }
      }
      for (Path document : documents) {
        if (!Files.readString(document).contains("java.io.tmpdir")) {
          offences.add(repository.relativize(document)
              + ": no writable java.io.tmpdir precondition for the owner check");
        }
      }
      assertEquals(List.of(), offences);
      String skillText = Files.readString(skill.resolve("SKILL.md"));
      assertTrue(skillText.contains("{ name: tmp, mountPath: /tmp }"),
          "the recipe keeps /tmp writable for the owner probe");
      assertTrue(skillText.contains("readOnlyRootFilesystem: true"),
          "the recipe shows the hardened case the precondition is about");
      assertTrue(skillText.contains("### Secret files in containers"), "the recipe section");
      assertTrue(skillText.contains("initContainers:"), "the init container");
      assertTrue(skillText.contains("cp /secret/client-secret /oidc/secret/client-secret"),
          "the copy follows the link");
      assertTrue(skillText.contains("chmod 0400 /oidc/secret/client-secret"), "owner-only copy");
      assertTrue(skillText.contains("value: /oidc/secret/client-secret"),
          "the application names the copy, not the volume");
    }
  }

  // ── helpers ────────────────────────────────────────────────────

  /**
   * The layout Kubernetes writes for a secret volume: the key file in a timestamped directory,
   * {@code ..data} a symbolic link to that directory, the key a symbolic link into
   * {@code ..data/}. The file behind the links carries {@code mode} (the {@code defaultMode}).
   */
  private static Path kubernetesSecretVolume(Path mount, String mode) throws IOException {
    Files.createDirectories(mount);
    Path timestamped = Files.createDirectory(mount.resolve("..2026_12_09_10_00_00.000000001"));
    Path file = timestamped.resolve(KUBERNETES_KEY);
    Files.writeString(file, SYNTHETIC_SECRET, StandardCharsets.UTF_8);
    Files.setPosixFilePermissions(file, PosixFilePermissions.fromString(mode));
    Files.createSymbolicLink(mount.resolve("..data"), timestamped.getFileName());
    Files.createSymbolicLink(mount.resolve(KUBERNETES_KEY),
        Path.of("..data").resolve(KUBERNETES_KEY));
    return mount;
  }

  /**
   * The documented init-container copy: {@code umask 077 && mkdir /oidc/secret &&
   * cp /secret/client-secret /oidc/secret/client-secret && chmod 0400 ...} into an
   * {@code emptyDir} that, as Kubernetes creates it, everybody may write.
   */
  private static Path initContainerCopy(Path mount, Path emptyDir) throws IOException {
    Files.createDirectory(emptyDir);
    Files.setPosixFilePermissions(emptyDir, PosixFilePermissions.fromString("rwxrwxrwx"));
    Path secretDir = Files.createDirectory(emptyDir.resolve("secret"),
        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
    Path copy = Files.copy(mount.resolve(KUBERNETES_KEY), secretDir.resolve(KUBERNETES_KEY));
    Files.setPosixFilePermissions(copy, PosixFilePermissions.fromString("r--------"));
    return copy;
  }

  /** A secret volume with {@code defaultMode: 0440} and the init-container copy of its key. */
  private static Path recipeCopy(Path dir) throws IOException {
    return initContainerCopy(kubernetesSecretVolume(dir.resolve("secret"), "r--r-----"),
        dir.resolve("oidc"));
  }

  /**
   * Runs the generated {@code OidcClientAuth.clientAuth()} in a fresh JVM whose
   * {@code user.name} is {@code ?} — what the JDK reports for a uid without a user database
   * entry — and whose {@code java.io.tmpdir} is {@code tmpdir}, so the owner check has to use its
   * probe file. Returns the launcher's single line: {@code accepted <length>} or
   * {@code refused <message>}.
   */
  private static String clientAuthInFreshJvm(Path out, Path secretFile, Path tmpdir)
      throws IOException, InterruptedException {
    String classPath = out.resolve("classes") + File.pathSeparator
        + System.getProperty("java.class.path");
    Path launcherClasses = compileLauncher(out, classPath);
    Path java = Path.of(System.getProperty("java.home"), "bin", "java");
    ProcessBuilder builder = new ProcessBuilder(java.toString(),
        "-Duser.name=?",
        "-Djava.io.tmpdir=" + tmpdir,
        "-D" + SECRET_FILE_PROPERTY + "=" + secretFile,
        "-cp", launcherClasses + File.pathSeparator + classPath,
        BASE_PACKAGE + ".security.oidc.Rf11Launcher");
    builder.environment().keySet().removeIf(name -> name.startsWith("OIDC_CLIENT_SECRET"));
    Path stderr = out.resolve("rf11-launcher.err");
    builder.redirectError(stderr.toFile());
    Process process = builder.start();
    String stdout = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    assertTrue(process.waitFor(60, TimeUnit.SECONDS), "the launcher JVM must finish");
    assertEquals(0, process.exitValue(), () -> "launcher failed: " + readQuietly(stderr));
    List<String> lines = stdout.lines().filter(line -> !line.isBlank()).toList();
    assertEquals(1, lines.size(), () -> stdout + readQuietly(stderr));
    return lines.getFirst();
  }

  private static Path compileLauncher(Path out, String classPath) throws IOException {
    Path classes = out.resolve("rf11-launcher");
    if (Files.isRegularFile(classes.resolve(BASE_PACKAGE.replace('.', '/'))
        .resolve("security/oidc/Rf11Launcher.class"))) {
      return classes;
    }
    Path source = out.resolve("rf11-src").resolve(BASE_PACKAGE.replace('.', '/'))
        .resolve("security/oidc/Rf11Launcher.java");
    Files.createDirectories(source.getParent());
    Files.createDirectories(classes);
    Files.writeString(source, """
        package %s.security.oidc;

        import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;

        public final class Rf11Launcher {
          public static void main(String[] args) {
            try {
              ClientAuthentication auth = OidcClientAuth.clientAuth();
              if (auth instanceof ClientAuthentication.ClientSecretBasic basic) {
                System.out.println("accepted " + basic.secret().length());
              } else {
                System.out.println("unexpected " + auth.getClass().getSimpleName());
              }
            } catch (IllegalStateException refused) {
              System.out.println("refused " + refused.getMessage());
            }
          }
        }
        """.formatted(BASE_PACKAGE));
    JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
    assertTrue(compiler != null, "a JDK with javax.tools is required");
    DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
    try (StandardJavaFileManager files = compiler.getStandardFileManager(diagnostics, null,
        StandardCharsets.UTF_8)) {
      boolean compiled = compiler.getTask(null, files, diagnostics,
          List.of("-classpath", classPath, "-d", classes.toString(), "-proc:none"), null,
          files.getJavaFileObjectsFromPaths(List.of(source))).call();
      assertTrue(compiled, () -> "the launcher must compile: " + diagnostics.getDiagnostics());
    }
    return classes;
  }

  private static String readQuietly(Path file) {
    try {
      return Files.exists(file) ? Files.readString(file) : "";
    } catch (IOException unreadable) {
      return "(stderr unreadable: " + unreadable.getClass().getSimpleName() + ")";
    }
  }

  private static Path skillsRoot() {
    for (Path dir = Path.of("").toAbsolutePath(); dir != null; dir = dir.getParent()) {
      Path candidate = dir.resolve(SKILLS);
      if (Files.isDirectory(candidate.resolve(SKILL))) {
        return candidate;
      }
    }
    return Assumptions.abort("the skill sources are not part of this source tree: " + SKILLS);
  }

  private static Map<String, String> slots(String clientAuth) {
    Map<String, String> slots = new LinkedHashMap<>();
    slots.put("BASE_PACKAGE", BASE_PACKAGE);
    slots.put("BASE_PATH", BASE_PACKAGE.replace('.', '/'));
    slots.put("VENDOR", "keycloak");
    slots.put("VENDOR_PROFILE", "KeycloakProfile");
    slots.put("VENDOR_PROFILE_PKG", "eu.jsentinel.jcustos.identity.vendor.keycloak");
    slots.put("VENDOR_PROFILE_EXPR", "KeycloakProfile.INSTANCE");
    slots.put("ISSUER", "https://login.example.com/realms/app");
    slots.put("CLIENT_ID", CLIENT_ID);
    slots.put("CLIENT_AUTH", clientAuth);
    slots.put("APP_PREFIX", APP_PREFIX);
    slots.put("REDIRECT_URI", "https://app.example.com/oauth2/callback");
    slots.put("POST_LOGOUT_URI", "https://app.example.com/");
    slots.put("SCOPES", "\"openid\", \"profile\", \"email\"");
    return slots;
  }

  private static String render(Path template, Map<String, String> slots) throws IOException {
    String text = Files.readString(template);
    for (Map.Entry<String, String> slot : slots.entrySet()) {
      text = text.replace("{{" + slot.getKey() + "}}", slot.getValue());
    }
    Matcher left = Pattern.compile("\\{\\{[A-Z_]+}}").matcher(text);
    assertFalse(left.find(), () -> template.getFileName() + " has an unknown slot " + left.group());
    return text;
  }

  /**
   * Renders the OIDC wiring classes for one client type, compiles them against this module's
   * class path and returns a child class loader over the output.
   */
  private static URLClassLoader renderAndCompile(String clientAuth, Path out) throws IOException {
    Path references = skillsRoot().resolve(SKILL).resolve("references");
    Map<String, String> slots = slots(clientAuth);
    Path sources = out.resolve("src");
    Path classes = out.resolve("classes");
    Path oidc = sources.resolve(BASE_PACKAGE.replace('.', '/')).resolve("security/oidc");
    Path bootstrap = sources.resolve(BASE_PACKAGE.replace('.', '/')).resolve("security/bootstrap");
    Files.createDirectories(oidc);
    Files.createDirectories(bootstrap);
    Files.createDirectories(classes);
    Map<Path, String> rendered = Map.of(
        oidc.resolve("OidcClients.java"), "OidcClients.java.tmpl",
        oidc.resolve("OidcClientAuth.java"), "OidcClientAuth." + clientAuth + ".java.tmpl",
        bootstrap.resolve("BootstrapExtension.java"), "BootstrapExtension.java.tmpl",
        bootstrap.resolve("OidcBootstrapExtension.java"), "OidcBootstrapExtension.java.tmpl");
    for (Map.Entry<Path, String> file : rendered.entrySet()) {
      Files.writeString(file.getKey(), render(references.resolve(file.getValue()), slots));
    }

    JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
    assertTrue(compiler != null, "a JDK with javax.tools is required");
    DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
    try (StandardJavaFileManager files = compiler.getStandardFileManager(diagnostics, null,
        StandardCharsets.UTF_8)) {
      List<String> options = List.of("-classpath", System.getProperty("java.class.path"),
          "-d", classes.toString(), "-proc:none");
      boolean compiled = compiler.getTask(null, files, diagnostics, options, null,
          files.getJavaFileObjectsFromPaths(rendered.keySet())).call();
      String errors = diagnostics.getDiagnostics().stream()
          .filter(d -> d.getKind() == Diagnostic.Kind.ERROR)
          .map(Object::toString)
          .reduce("", (a, b) -> a + "\n" + b);
      assertTrue(compiled, "the rendered templates must compile:" + errors);
    }
    return new URLClassLoader(new URL[] {classes.toUri().toURL()},
        OidcClientAuthSkillTemplateTest.class.getClassLoader());
  }

  private static Path classFile(Path out, String simpleName) {
    return out.resolve("classes").resolve(BASE_PACKAGE.replace('.', '/'))
        .resolve("security/oidc").resolve(simpleName + ".class");
  }

  private static Method method(ClassLoader loader, String name, Class<?>... parameters)
      throws ReflectiveOperationException {
    Class<?> auth = loader.loadClass(BASE_PACKAGE + ".security.oidc.OidcClientAuth");
    Method method = auth.getDeclaredMethod(name, parameters);
    method.setAccessible(true);
    return method;
  }

  private static ClientAuthentication clientAuth(ClassLoader loader,
                                                 UnaryOperator<String> systemProperty,
                                                 UnaryOperator<String> environment)
      throws ReflectiveOperationException {
    Method method = method(loader, "clientAuth", UnaryOperator.class, UnaryOperator.class);
    return (ClientAuthentication) method.invoke(null, systemProperty, environment);
  }

  private static IllegalStateException refusal(ClassLoader loader,
                                                UnaryOperator<String> systemProperty,
                                                UnaryOperator<String> environment) {
    InvocationTargetException thrown = assertThrows(InvocationTargetException.class,
        () -> clientAuth(loader, systemProperty, environment));
    IllegalStateException refused =
        assertInstanceOf(IllegalStateException.class, thrown.getCause());
    assertFalse(refused.getMessage().contains(SYNTHETIC_SECRET), refused.getMessage());
    return refused;
  }

  private static void assertSecret(ClientAuthentication auth) {
    ClientAuthentication.ClientSecretBasic basic =
        assertInstanceOf(ClientAuthentication.ClientSecretBasic.class, auth);
    assertEquals(CLIENT_ID, basic.clientId());
    char[] secret = basic.secret().asChars();
    try {
      assertArrayEquals(SYNTHETIC_SECRET.toCharArray(), secret);
    } finally {
      Arrays.fill(secret, '\0');
    }
  }

  private static UnaryOperator<String> property(Path file) {
    return name -> SECRET_FILE_PROPERTY.equals(name) ? file.toString() : null;
  }

  private static UnaryOperator<String> env(String variable, String value) {
    return name -> variable.equals(name) ? value : null;
  }

  private static Path secretFile(Path dir, String content, String permissions) throws IOException {
    Path file = Files.createTempFile(dir, "client-secret-", ".txt");
    Files.writeString(file, content, StandardCharsets.UTF_8);
    Files.setPosixFilePermissions(file, PosixFilePermissions.fromString(permissions));
    return file;
  }

  private static void assumePosix() {
    Assumptions.assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"),
        "POSIX permissions are required for this case");
  }

  private static boolean contains(byte[] haystack, byte[] needle) {
    outer:
    for (int i = 0; i <= haystack.length - needle.length; i++) {
      for (int j = 0; j < needle.length; j++) {
        if (haystack[i + j] != needle[j]) {
          continue outer;
        }
      }
      return true;
    }
    return false;
  }

  private static void deleteTree(Path root) throws IOException {
    if (root == null || !Files.exists(root)) {
      return;
    }
    try (Stream<Path> paths = Files.walk(root)) {
      for (Path path : paths.sorted((a, b) -> b.getNameCount() - a.getNameCount()).toList()) {
        Files.deleteIfExists(path);
      }
    }
  }
}
