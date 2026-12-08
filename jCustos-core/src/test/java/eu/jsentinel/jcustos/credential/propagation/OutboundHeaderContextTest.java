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

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("OutboundHeaderContext")
class OutboundHeaderContextTest {

  @AfterEach
  void cleanup() { OutboundHeaderContext.clear(); }

  @Test
  @DisplayName("bind + current returns the value")
  void roundTrip() {
    OutboundHeaderContext.bind(new HeaderValue("Authorization", "Bearer abc"));
    assertEquals("Authorization", OutboundHeaderContext.current().orElseThrow().name());
    assertEquals("Bearer abc", OutboundHeaderContext.current().orElseThrow().value());
  }

  @Test
  @DisplayName("clear() sets current back to empty")
  void clearEmpties() {
    OutboundHeaderContext.bind(new HeaderValue("Authorization", "v"));
    OutboundHeaderContext.clear();
    assertTrue(OutboundHeaderContext.current().isEmpty());
  }

  @Test
  @DisplayName("Nested bind raises IllegalStateException")
  void nestedBindRaises() {
    OutboundHeaderContext.bind(new HeaderValue("X", "first"));
    assertThrows(IllegalStateException.class,
        () -> OutboundHeaderContext.bind(new HeaderValue("X", "second")));
  }

  @Test
  @DisplayName("clear() is idempotent")
  void clearIdempotent() {
    OutboundHeaderContext.clear();
    OutboundHeaderContext.clear();
  }

  @Test
  @DisplayName("Two threads see independent slots")
  void threadIsolation() throws InterruptedException {
    OutboundHeaderContext.bind(new HeaderValue("X", "main"));
    AtomicReference<Optional<HeaderValue>> other = new AtomicReference<>();
    CountDownLatch latch = new CountDownLatch(1);
    Thread worker = new Thread(() -> {
      other.set(OutboundHeaderContext.current());
      latch.countDown();
    });
    worker.start();
    latch.await();
    worker.join();
    assertTrue(other.get().isEmpty(), "worker thread must not see main's slot");
    assertEquals("main", OutboundHeaderContext.current().orElseThrow().value());
  }

  /**
   * SB56 (CWE-441, CWE-522): a scope carries exactly the header resolved for one call. An
   * empty scope masks the enclosing header instead of letting it through, and closing a
   * scope restores the enclosing value.
   */
  @Nested
  @DisplayName("open(Optional) scopes (SB56)")
  class Scopes {

    private final HeaderValue outer = new HeaderValue("Authorization", "Bearer outer");
    private final HeaderValue inner = new HeaderValue("Authorization", "Bearer inner");

    @Test
    @DisplayName("an empty scope masks the enclosing header and restores it on close")
    void emptyScopeMasks() {
      try (OutboundHeaderContext.Scope outerScope = OutboundHeaderContext.open(Optional.of(outer))) {
        assertEquals(Optional.of(outer), OutboundHeaderContext.current());
        try (OutboundHeaderContext.Scope masked = OutboundHeaderContext.open(Optional.empty())) {
          assertTrue(OutboundHeaderContext.current().isEmpty(),
              "a call without a header must not see the enclosing call's header");
          assertTrue(masked.isOpen());
        }
        assertEquals(Optional.of(outer), OutboundHeaderContext.current(), "restored");
        assertTrue(outerScope.isOpen());
      }
      assertTrue(OutboundHeaderContext.current().isEmpty());
    }

    @Test
    @DisplayName("a scope with a header replaces the enclosing one without raising, then restores it")
    void nestedScopeReplaces() {
      try (OutboundHeaderContext.Scope ignored = OutboundHeaderContext.open(Optional.of(outer))) {
        try (OutboundHeaderContext.Scope nested = OutboundHeaderContext.open(Optional.of(inner))) {
          assertEquals(Optional.of(inner), OutboundHeaderContext.current());
        }
        assertEquals(Optional.of(outer), OutboundHeaderContext.current());
      }
      assertTrue(OutboundHeaderContext.current().isEmpty());
    }

    @Test
    @DisplayName("a scope restores an enclosing bind() value and leaves an empty slot empty")
    void restoresBindValueAndEmptySlot() {
      OutboundHeaderContext.bind(outer);
      try (OutboundHeaderContext.Scope ignored = OutboundHeaderContext.open(Optional.empty())) {
        assertTrue(OutboundHeaderContext.current().isEmpty());
      }
      assertEquals(Optional.of(outer), OutboundHeaderContext.current());
      OutboundHeaderContext.clear();
      try (OutboundHeaderContext.Scope ignored = OutboundHeaderContext.open(Optional.of(inner))) {
        assertEquals(Optional.of(inner), OutboundHeaderContext.current());
      }
      assertTrue(OutboundHeaderContext.current().isEmpty());
    }

    @Test
    @DisplayName("close() is idempotent - a second close does not restore twice")
    void closeIdempotent() {
      OutboundHeaderContext.Scope outerScope = OutboundHeaderContext.open(Optional.of(outer));
      OutboundHeaderContext.Scope innerScope = OutboundHeaderContext.open(Optional.of(inner));
      innerScope.close();
      assertFalse(innerScope.isOpen());
      try (OutboundHeaderContext.Scope later = OutboundHeaderContext.open(Optional.empty())) {
        innerScope.close();
        assertTrue(OutboundHeaderContext.current().isEmpty(),
            "a repeated close must not bring back a header over a later scope");
      }
      outerScope.close();
      outerScope.close();
      assertTrue(OutboundHeaderContext.current().isEmpty());
    }

    @Test
    @DisplayName("bind()/clear() keep their contract: a bind inside a scope with a header raises")
    void bindInsideHeaderScopeRaises() {
      try (OutboundHeaderContext.Scope ignored = OutboundHeaderContext.open(Optional.of(outer))) {
        assertThrows(IllegalStateException.class, () -> OutboundHeaderContext.bind(inner));
        assertEquals(Optional.of(outer), OutboundHeaderContext.current());
      }
      assertTrue(OutboundHeaderContext.current().isEmpty());
    }

    @Test
    @DisplayName("bind()/clear() inside an empty scope leaves the scope to restore the enclosing header")
    void bindClearInsideEmptyScope() {
      try (OutboundHeaderContext.Scope ignored = OutboundHeaderContext.open(Optional.of(outer))) {
        try (OutboundHeaderContext.Scope masked = OutboundHeaderContext.open(Optional.empty())) {
          OutboundHeaderContext.bind(inner);
          assertEquals(Optional.of(inner), OutboundHeaderContext.current());
          OutboundHeaderContext.clear();
        }
        assertEquals(Optional.of(outer), OutboundHeaderContext.current());
      }
    }

    @Test
    @DisplayName("a slot changed under the scope is emptied on close rather than restored")
    void foreignValueFailsClosed() {
      try (OutboundHeaderContext.Scope ignored = OutboundHeaderContext.open(Optional.of(outer))) {
        try (OutboundHeaderContext.Scope masked = OutboundHeaderContext.open(Optional.empty())) {
          OutboundHeaderContext.bind(inner); // never cleared
        }
        assertTrue(OutboundHeaderContext.current().isEmpty(),
            "neither the leaked inner header nor a guess at the outer one is sent");
      }
      assertTrue(OutboundHeaderContext.current().isEmpty());
    }

    @Test
    @DisplayName("closing on another thread raises and leaves the opening thread's slot alone")
    void foreignThreadCloseRaises() throws InterruptedException {
      OutboundHeaderContext.Scope scope = OutboundHeaderContext.open(Optional.of(outer));
      AtomicReference<Throwable> failure = new AtomicReference<>();
      Thread other = new Thread(() -> {
        try {
          scope.close();
        } catch (Throwable t) {
          failure.set(t);
        }
      });
      other.start();
      other.join();
      assertTrue(failure.get() instanceof IllegalStateException, "got " + failure.get());
      assertTrue(scope.isOpen());
      assertEquals(Optional.of(outer), OutboundHeaderContext.current());
      scope.close();
      assertTrue(OutboundHeaderContext.current().isEmpty());
    }

    @Test
    @DisplayName("open(null) is rejected")
    void nullRejected() {
      assertThrows(NullPointerException.class, () -> OutboundHeaderContext.open(null));
    }
  }
}
