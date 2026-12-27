package eu.jsentinel.jcustos.demo.skill.standalone.security.model;

import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.demo.skill.standalone.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStorageFactory;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStoragePair;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.EnumSet;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL062: a user storage written before 00.87.00 - whose {@code AppUsersRoot} has no
 * {@code highestIssuedId} field - still opens. Eclipse-Store's legacy type mapping loads the new
 * field as {@code 0}, and the directory falls back to the highest stored id, so the id of a stored
 * account is not issued again. If the mapping failed, an existing installation would not start.
 *
 * <p>The old layout is real: the test compiles the {@code AppUsersRoot} of 00.86.00 (only
 * {@code byUsername}) under its own name, loads it through a class loader of its own, and stores
 * it with a real Eclipse-Store storage. The storage is then opened with the current classes.
 */
@DisplayName("SL062 — a storage with the layout of 00.86.00 opens and keeps its ids")
class EclipseStoreUserDirectoryPersistenceLegacyLayoutTest {

  private static final PasswordHashingService HASHING = PasswordHashingServices.defaults();
  private static final String PACKAGE = EclipseStoreUserDirectoryPersistence.class.getPackageName();
  private static final String OUTER = EclipseStoreUserDirectoryPersistence.class.getName();
  private static final String ROOT = EclipseStoreUserDirectoryPersistence.AppUsersRoot.class.getName();
  private static final long LEGACY_ID = 1500L;
  private static final String LEGACY_HASH = "$pwh$synthetic-legacy";

  /** {@code AppUsersRoot} as it was up to 00.86.00: the accounts, no id mark. */
  private static final String LEGACY_SOURCE = """
      package %s;

      public final class EclipseStoreUserDirectoryPersistence {
        public static final class AppUsersRoot {
          public java.util.Map<String, StoredUser> byUsername = new java.util.LinkedHashMap<>();
        }
      }
      """.formatted(PACKAGE);

  @Test
  @DisplayName("the old root loads with mark 0, the directory starts from the highest stored id")
  void legacyStorageOpens(@TempDir Path appStorage, @TempDir Path legacyClasses) throws Exception {
    writeLegacyStorage(appStorage, compileLegacyRoot(legacyClasses));

    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(appStorage)) {
      EclipseStoreUserDirectoryPersistence persistence = new EclipseStoreUserDirectoryPersistence(pair.app());
      assertTrue(pair.app().root() instanceof EclipseStoreUserDirectoryPersistence.AppUsersRoot,
          "the stored root is taken over, not refused as foreign");
      assertEquals(0L, persistence.loadHighestIssuedId(), "the field the old layout lacks loads as 0");
      Map<String, StoredUser> loaded = persistence.load();
      assertEquals(LEGACY_HASH, loaded.get("legacy-admin").passwordHash());

      PersistentUserDirectory directory = new PersistentUserDirectory(persistence, HASHING);
      assertEquals(LEGACY_ID, directory.highestIssuedId(), "the highest stored id stands in for the mark");
      assertTrue(directory.hasAnyAdministrator());
      assertThrows(IllegalStateException.class, () -> directory.registerWithHashedPassword("reused",
          LEGACY_HASH, new User(LEGACY_ID, "Reused", EnumSet.of(AuthorizationRole.USER))));
      directory.registerWithHashedPassword("newer", LEGACY_HASH,
          new User(LEGACY_ID + 1, "Newer", EnumSet.of(AuthorizationRole.USER)));
    }
    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(appStorage)) {
      EclipseStoreUserDirectoryPersistence persistence = new EclipseStoreUserDirectoryPersistence(pair.app());
      assertEquals(LEGACY_ID + 1, persistence.loadHighestIssuedId(), "the first save wrote the mark");
      assertEquals(2, persistence.load().size());
      assertFalse(persistence.load().get("legacy-admin").user().roles().isEmpty());
    }
  }

  /** Compiles {@link #LEGACY_SOURCE}; skips the test when the JVM has no compiler. */
  private static Path compileLegacyRoot(Path classes) throws IOException {
    JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
    Assumptions.assumeTrue(compiler != null, "no system Java compiler in this JVM");
    Path source = classes.resolve("src").resolve(PACKAGE.replace('.', '/'))
        .resolve("EclipseStoreUserDirectoryPersistence.java");
    Files.createDirectories(source.getParent());
    Files.writeString(source, LEGACY_SOURCE, StandardCharsets.UTF_8);
    Path out = classes.resolve("out");
    Files.createDirectories(out);
    String classpath;
    try {
      classpath = Path.of(StoredUser.class.getProtectionDomain().getCodeSource().getLocation().toURI())
          .toString();
    } catch (java.net.URISyntaxException failure) {
      throw new IllegalStateException(failure);
    }
    ByteArrayOutputStream diagnostics = new ByteArrayOutputStream();
    int status = compiler.run(null, diagnostics, diagnostics,
        "-d", out.toString(), "-cp", classpath, "-proc:none", source.toString());
    assertEquals(0, status, () -> diagnostics.toString(StandardCharsets.UTF_8));
    return out;
  }

  /** Stores one administrator under the old root, as a pre-00.87.00 installation did. */
  private static void writeLegacyStorage(Path appStorage, Path legacyClasses) throws Exception {
    LegacyLoader loader = new LegacyLoader(legacyClasses);
    Class<?> legacyRoot = loader.loadClass(ROOT);
    assertFalse(legacyRoot == EclipseStoreUserDirectoryPersistence.AppUsersRoot.class);
    assertThrows(NoSuchFieldException.class, () -> legacyRoot.getField("highestIssuedId"),
        "the old layout has no mark");
    Object root = legacyRoot.getConstructor().newInstance();
    @SuppressWarnings("unchecked")
    Map<String, StoredUser> accounts = (Map<String, StoredUser>) legacyRoot.getField("byUsername").get(root);
    accounts.put("legacy-admin", new StoredUser(new User(LEGACY_ID, "Legacy Admin",
        EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER)), LEGACY_HASH));
    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(appStorage)) {
      pair.app().setRoot(root);
      pair.app().storeRoot();
    }
  }

  /**
   * Defines the two compiled legacy classes itself and leaves every other class - Eclipse-Store,
   * {@link StoredUser}, {@link User} - to the test's class loader.
   */
  private static final class LegacyLoader extends ClassLoader {

    private final Path classes;

    LegacyLoader(Path classes) {
      super(EclipseStoreUserDirectoryPersistenceLegacyLayoutTest.class.getClassLoader());
      this.classes = classes;
    }

    @Override
    protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
      if (!name.equals(OUTER) && !name.equals(ROOT)) {
        return super.loadClass(name, resolve);
      }
      synchronized (getClassLoadingLock(name)) {
        Class<?> loaded = findLoadedClass(name);
        if (loaded == null) {
          try {
            byte[] bytes = Files.readAllBytes(classes.resolve(name.replace('.', '/') + ".class"));
            loaded = defineClass(name, bytes, 0, bytes.length);
          } catch (IOException failure) {
            throw new ClassNotFoundException(name, failure);
          }
        }
        if (resolve) {
          resolveClass(loaded);
        }
        return loaded;
      }
    }
  }
}
