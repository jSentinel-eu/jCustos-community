package eu.jsentinel.jcustos.demo.skill.vaadin.security.model;

import org.eclipse.store.storage.embedded.types.EmbeddedStorage;
import org.eclipse.store.storage.embedded.types.EmbeddedStorageManager;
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
 * root is not its own, and releases storage and directory lock. Up to 00.86.00 it replaced such a
 * root with an empty user directory and stored it - every account, or another application's
 * data, was gone, and the first-administrator setup was offered again. Real Eclipse-Store
 * storages in a temporary directory.
 */
@DisplayName("SL082 — a foreign root refuses the start and is left as it is")
class EclipseStoreUserDirectoryPersistenceForeignRootTest {

  private static final String FOREIGN_CONTENT = "sl082-content-of-another-application";

  @Test
  @DisplayName("a root of another type is refused with the code and the type, never the content")
  void foreignRootIsRefused(@TempDir Path storage) {
    EmbeddedStorageManager foreign = EmbeddedStorage.start(storage);
    try {
      foreign.setRoot(new ArrayList<>(List.of(FOREIGN_CONTENT)));
      foreign.storeRoot();
    } finally {
      foreign.shutdown();
    }

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> new EclipseStoreUserDirectoryPersistence(storage));
    String message = refused.getMessage();
    assertTrue(message.startsWith(EclipseStoreUserDirectoryPersistence.FOREIGN_ROOT_CODE), message);
    assertTrue(message.contains(ArrayList.class.getName()), message);
    assertTrue(message.contains("Nothing was changed"), message);
    assertFalse(message.contains(FOREIGN_CONTENT), "the content stays out of the message: " + message);

    // storage and lock were released: a second attempt fails on the root again, not on the lock
    IllegalStateException again = assertThrows(IllegalStateException.class,
        () -> new EclipseStoreUserDirectoryPersistence(storage));
    assertTrue(again.getMessage().startsWith(EclipseStoreUserDirectoryPersistence.FOREIGN_ROOT_CODE),
        again.getMessage());

    EmbeddedStorageManager reopened = EmbeddedStorage.start(storage);
    try {
      assertEquals(List.of(FOREIGN_CONTENT), reopened.root(), "the stored root is unchanged");
    } finally {
      reopened.shutdown();
    }
  }

  @Test
  @DisplayName("the code is the one of the framework storage")
  void codeMatchesTheFramework() {
    assertEquals("persistence/foreign-root", EclipseStoreUserDirectoryPersistence.FOREIGN_ROOT_CODE);
  }

  @Test
  @DisplayName("an empty storage gets a new user directory, and an existing one is taken over")
  void ownRootIsUsed(@TempDir Path storage) {
    EclipseStoreUserDirectoryPersistence created = new EclipseStoreUserDirectoryPersistence(storage);
    try {
      assertTrue(created.load().isEmpty());
      created.save(Map.of("kept", new StoredUser(new User(7L, "Kept", Set.of()), "$pwh$synthetic")), 7L);
    } finally {
      created.close();
    }
    EclipseStoreUserDirectoryPersistence reopened = new EclipseStoreUserDirectoryPersistence(storage);
    try {
      assertEquals(1, reopened.load().size());
      assertTrue(reopened.load().containsKey("kept"));
      assertEquals(7L, reopened.loadHighestIssuedId());
    } finally {
      reopened.close();
    }
  }
}
