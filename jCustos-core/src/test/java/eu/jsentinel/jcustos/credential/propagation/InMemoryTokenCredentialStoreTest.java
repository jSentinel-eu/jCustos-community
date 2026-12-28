/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.credential.propagation;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("InMemoryTokenCredentialStore — Store contract")
class InMemoryTokenCredentialStoreTest {

  @Test
  @DisplayName("Fresh store is empty")
  void freshIsEmpty() {
    TokenCredentialStore store = new InMemoryTokenCredentialStore();
    assertTrue(store.current().isEmpty());
  }

  @Test
  @DisplayName("bind followed by current returns the bound credential")
  void bindThenCurrent() {
    TokenCredentialStore store = new InMemoryTokenCredentialStore();
    BearerToken token = new BearerToken("abc");
    store.bind(token);
    assertEquals(token, store.current().orElseThrow());
  }

  @Test
  @DisplayName("Re-bind replaces the previous entry")
  void rebindReplaces() {
    TokenCredentialStore store = new InMemoryTokenCredentialStore();
    store.bind(new BearerToken("first"));
    store.bind(new BearerToken("second"));
    assertEquals("second", ((BearerToken) store.current().orElseThrow()).value());
  }

  @Test
  @DisplayName("clear() returns the store to the empty state")
  void clearEmpties() {
    TokenCredentialStore store = new InMemoryTokenCredentialStore();
    store.bind(new BearerToken("abc"));
    store.clear();
    assertTrue(store.current().isEmpty());
  }

  @Test
  @DisplayName("clear() is idempotent")
  void clearIdempotent() {
    TokenCredentialStore store = new InMemoryTokenCredentialStore();
    store.clear();
    store.clear();
    assertTrue(store.current().isEmpty());
  }

  @Test
  @DisplayName("bind(null) throws NullPointerException")
  void bindNullRejected() {
    TokenCredentialStore store = new InMemoryTokenCredentialStore();
    assertThrows(NullPointerException.class, () -> store.bind(null));
  }

  @Test
  @DisplayName("SC042: one slot for every thread - B sees A's token, B's clear() empties A's")
  void slotIsSharedAcrossThreads() throws InterruptedException {
    InMemoryTokenCredentialStore store = new InMemoryTokenCredentialStore();
    assertInstanceOf(ProcessWideTokenCredentialStore.class, store);
    Thread sessionA = new Thread(() -> store.bind(new BearerToken("synthetic-token-A")));
    sessionA.start();
    sessionA.join();
    AtomicReference<Optional<TokenCredential>> seenByB = new AtomicReference<>();
    Thread sessionB = new Thread(() -> {
      seenByB.set(store.current());
      store.clear();
    });
    sessionB.start();
    sessionB.join();
    assertEquals("synthetic-token-A", ((BearerToken) seenByB.get().orElseThrow()).value(),
        "the store is process-wide: a session that never bound sees another one's token");
    AtomicReference<Optional<TokenCredential>> seenByA = new AtomicReference<>();
    Thread again = new Thread(() -> seenByA.set(store.current()));
    again.start();
    again.join();
    assertTrue(seenByA.get().isEmpty(), "a clear() of one session empties the slot for all");
  }
}
