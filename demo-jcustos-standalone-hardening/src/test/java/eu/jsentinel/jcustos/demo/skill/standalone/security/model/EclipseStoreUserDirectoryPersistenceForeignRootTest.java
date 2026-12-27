package eu.jsentinel.jcustos.demo.skill.standalone.security.model;

import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStorageFactory;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStoragePair;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL082 (CWE-665, CWE-636): {@link EclipseStoreUserDirectoryPersistence} refuses a storage whose
 * root is not its own. Up to 00.86.00 it replaced such a root with an empty user directory and
 * stored it - every account, or another application's data, was gone, and the first-administrator
 * setup was offered again. Real Eclipse-Store storages in a temporary directory.
 */
@DisplayName("SL082 — a foreign root refuses the start and is left as it is")
class EclipseStoreUserDirectoryPersistenceForeignRootTest {

  private static final String FOREIGN_CONTENT = "sl082-content-of-another-application";

  @Test
  @DisplayName("a root of another type is refused with the code and the type, never the content")
  void foreignRootIsRefused(@TempDir Path appStorage) {
    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(appStorage)) {
      pair.app().setRoot(new ArrayList<>(List.of(FOREIGN_CONTENT)));
      pair.app().storeRoot();
    }
    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(appStorage)) {
      IllegalStateException refused = assertThrows(IllegalStateException.class,
          () -> new EclipseStoreUserDirectoryPersistence(pair.app()));
      String message = refused.getMessage();
      assertTrue(message.startsWith(EclipseStoreUserDirectoryPersistence.FOREIGN_ROOT_CODE), message);
      assertTrue(message.contains(ArrayList.class.getName()), message);
      assertTrue(message.contains("Nothing was changed"), message);
      assertFalse(message.contains(FOREIGN_CONTENT), "the content stays out of the message: " + message);
      assertEquals(List.of(FOREIGN_CONTENT), pair.app().root(), "the root is unchanged in memory");
    }
    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(appStorage)) {
      assertEquals(List.of(FOREIGN_CONTENT), pair.app().root(), "the stored root is unchanged");
    }
  }

  @Test
  @DisplayName("the code is the one of the framework storage")
  void codeMatchesTheFramework() {
    assertEquals("persistence/foreign-root", EclipseStoreUserDirectoryPersistence.FOREIGN_ROOT_CODE);
  }

  @Test
  @DisplayName("an empty storage gets a new user directory, and an existing one is taken over")
  void ownRootIsUsed(@TempDir Path appStorage) {
    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(appStorage)) {
      EclipseStoreUserDirectoryPersistence persistence = new EclipseStoreUserDirectoryPersistence(pair.app());
      assertTrue(pair.app().root() instanceof EclipseStoreUserDirectoryPersistence.AppUsersRoot);
      assertTrue(persistence.load().isEmpty());
      persistence.save(Map.of("kept", new StoredUser(new User(7L, "Kept", Set.of()), "$pwh$synthetic")), 7L);
    }
    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(appStorage)) {
      EclipseStoreUserDirectoryPersistence persistence = new EclipseStoreUserDirectoryPersistence(pair.app());
      assertEquals(1, persistence.load().size());
      assertTrue(persistence.load().containsKey("kept"));
      assertEquals(7L, persistence.loadHighestIssuedId());
    }
  }
}
