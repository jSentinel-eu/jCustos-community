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
package eu.jsentinel.jcustos.authorization.api;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("SubjectStores")
class SubjectStoresTest {

  @AfterEach
  void tearDown() {
    SubjectStores.reset();
  }

  @Test
  @DisplayName("subjectStore returns configured store")
  void subjectStore_returnsConfigured() {
    InMemorySubjectStore store = new InMemorySubjectStore();
    SubjectStores.setSubjectStore(store);

    assertSame(store, SubjectStores.subjectStore());
  }

  @Test
  @DisplayName("configured store can round-trip subjects")
  void configuredStore_roundTrip() {
    InMemorySubjectStore store = new InMemorySubjectStore();
    SubjectStores.setSubjectStore(store);

    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);

    var result = SubjectStores.subjectStore().currentSubject(String.class);
    assertTrue(result.isPresent());
    assertEquals("alice", result.get());
  }

  @Test
  @DisplayName("reset clears configured store")
  void reset_clearsConfiguredStore() {
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    SubjectStores.reset();

    assertThrows(IllegalStateException.class, SubjectStores::subjectStore);
  }

  @Test
  @DisplayName("findSubjectStore returns empty when no SPI registered")
  void findSubjectStore_empty() {
    assertTrue(SubjectStores.findSubjectStore().isEmpty());
  }

  @Test
  @DisplayName("findSubjectStore returns the configured store when one is set")
  void findSubjectStore_returnsConfigured() {
    InMemorySubjectStore store = new InMemorySubjectStore();
    SubjectStores.setSubjectStore(store);

    var found = SubjectStores.findSubjectStore();
    assertTrue(found.isPresent());
    assertSame(store, found.get());
  }

  @Test
  @DisplayName("subjectStore returns the same cached instance on repeated calls")
  void subjectStore_returnsCachedInstance() {
    InMemorySubjectStore store = new InMemorySubjectStore();
    SubjectStores.setSubjectStore(store);

    assertSame(store, SubjectStores.subjectStore());
    assertSame(store, SubjectStores.subjectStore());
  }

  @Test
  @DisplayName("setSubjectStore(null) restores the unconfigured behaviour")
  void setNull_restoresUnconfigured() {
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    SubjectStores.setSubjectStore(null);

    assertTrue(SubjectStores.findSubjectStore().isEmpty());
    assertThrows(IllegalStateException.class, SubjectStores::subjectStore);
  }

  @Test
  @DisplayName("multiple SubjectStore implementations fail explicitly")
  void multipleSubjectStores_throwWithMessage() {
    var ex = assertThrows(IllegalStateException.class,
        () -> JCustosContext.requireSingleService(
            SubjectStore.class,
            java.util.List.of(new FirstSubjectStore(), new SecondSubjectStore())));

    assertTrue(ex.getMessage().contains("multiple implementations"));
    assertTrue(ex.getMessage().contains(FirstSubjectStore.class.getName()));
    assertTrue(ex.getMessage().contains(SecondSubjectStore.class.getName()));
  }

  // ── ER36 (CWE-1041): the subject store is a slot of the context ──

  @Test
  @DisplayName("ER36: SubjectStores keeps no process-wide cache of its own")
  void facade_declaresNoStaticSlot() {
    List<String> staticFields = Arrays.stream(SubjectStores.class.getDeclaredFields())
        .filter(field -> Modifier.isStatic(field.getModifiers()))
        .filter(field -> !field.isSynthetic())
        .map(Field::getName)
        .toList();

    assertEquals(List.of(), staticFields,
        "the subject store belongs in JCustosContext; SubjectStores must stay a stateless facade");
  }

  @Test
  @DisplayName("ER36: two isolated contexts each keep their own subject store")
  void isolatedContexts_doNotShareTheSubjectStore() {
    JCustosContext first = JCustosContext.createIsolated();
    JCustosContext second = JCustosContext.createIsolated();
    InMemorySubjectStore firstStore = new InMemorySubjectStore();
    InMemorySubjectStore secondStore = new InMemorySubjectStore();
    first.setSubjectStore(firstStore);
    second.setSubjectStore(secondStore);

    first.subjectStore().setCurrentSubject("alice", String.class);
    second.subjectStore().setCurrentSubject("bob", String.class);

    assertSame(firstStore, first.subjectStore());
    assertSame(secondStore, second.subjectStore());
    assertEquals(Optional.of("alice"), first.subjectStore().currentSubject(String.class));
    assertEquals(Optional.of("bob"), second.subjectStore().currentSubject(String.class));
    assertTrue(SubjectStores.findSubjectStore().isEmpty(),
        "a store installed in an isolated context must not leak into the default context");
  }

  @Test
  @DisplayName("ER36: the facade store is not visible to an isolated context")
  void facadeStore_isNotVisibleToIsolatedContext() {
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    JCustosContext isolated = JCustosContext.createIsolated();

    assertTrue(isolated.findSubjectStore().isEmpty());
    assertThrows(IllegalStateException.class, isolated::subjectStore);
  }

  @Test
  @DisplayName("ER36: the facade reads and writes the slot of the default context")
  void facade_delegatesToDefaultContext() {
    InMemorySubjectStore viaFacade = new InMemorySubjectStore();
    SubjectStores.setSubjectStore(viaFacade);
    assertSame(viaFacade, JCustosServiceResolver.current().subjectStore());

    InMemorySubjectStore viaContext = new InMemorySubjectStore();
    JCustosServiceResolver.current().setSubjectStore(viaContext);
    assertSame(viaContext, SubjectStores.subjectStore());
  }

  @Test
  @DisplayName("ER36: SubjectStores.reset clears only the subject-store slot")
  void reset_clearsOnlyTheSubjectStoreSlot() {
    JCustosContext context = JCustosServiceResolver.current();
    String loginRoute = "er36-login";
    context.setLoginRouteName(loginRoute);
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    try {
      SubjectStores.reset();

      assertTrue(context.findSubjectStore().isEmpty());
      assertEquals(loginRoute, context.loginRouteName());
    } finally {
      JCustosServiceResolver.resetAll();
    }
  }

  @Test
  @DisplayName("ER36: resetAll of an isolated context clears its own subject store only")
  void isolatedResetAll_clearsOwnSubjectStoreOnly() {
    InMemorySubjectStore defaultStore = new InMemorySubjectStore();
    SubjectStores.setSubjectStore(defaultStore);
    JCustosContext isolated = JCustosContext.createIsolated();
    isolated.setSubjectStore(new InMemorySubjectStore());

    isolated.resetAll();

    assertTrue(isolated.findSubjectStore().isEmpty());
    assertSame(defaultStore, SubjectStores.subjectStore());
  }

  @Test
  @DisplayName("ER36: JCustosServiceResolver.resetAll clears the subject store of the default context")
  void resolverResetAll_clearsDefaultSubjectStore() {
    SubjectStores.setSubjectStore(new InMemorySubjectStore());

    JCustosServiceResolver.resetAll();

    assertTrue(JCustosServiceResolver.current().findSubjectStore().isEmpty());
    assertTrue(SubjectStores.findSubjectStore().isEmpty());
  }

  @Test
  @DisplayName("ER36: restoring a snapshot puts the subject store back")
  void restore_putsTheSubjectStoreBack() {
    JCustosContext context = JCustosContext.createIsolated();
    InMemorySubjectStore before = new InMemorySubjectStore();
    context.setSubjectStore(before);
    JCustosContext.Snapshot snapshot = context.snapshot();
    context.setSubjectStore(new InMemorySubjectStore());

    context.restore(snapshot);

    assertSame(before, context.subjectStore());
  }

  @Test
  @DisplayName("ER36: a context refuses ambiguous SubjectStore registrations")
  void contextHelper_refusesAmbiguousSubjectStores() {
    var ex = assertThrows(IllegalStateException.class,
        () -> JCustosContext.findSingleService(
            SubjectStore.class,
            List.of(new FirstSubjectStore(), new SecondSubjectStore())));

    assertTrue(ex.getMessage().contains("multiple implementations"));
    assertTrue(ex.getMessage().contains(SubjectStore.class.getName()));
  }

  static class FirstSubjectStore extends InMemorySubjectStore {
  }

  static final class SecondSubjectStore extends InMemorySubjectStore {
  }
}
