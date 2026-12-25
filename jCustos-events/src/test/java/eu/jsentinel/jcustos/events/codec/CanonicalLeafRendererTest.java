package eu.jsentinel.jcustos.events.codec;

/*-
 * #%L
 * jCustos Events — Security Event Bus core
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */

import com.svenruppert.functional.result.Result;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.math.BigDecimal;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER59: the one whitelist and leaf rendering both reflection canonicalisers
 * share. Real values and local records only; no mocks.
 */
@DisplayName("ER59: CanonicalLeafRenderer — shared whitelist and leaf rendering")
class CanonicalLeafRendererTest {

  /** An enum whose toString() differs from its name — the canonical text is the name. */
  enum Mood {
    CALM {
      @Override
      public String toString() {
        return "calm-display";
      }
    },
    ANGRY
  }

  record Leaves(String s, int i, Long l, boolean b, char c, Mood mood, Instant at,
      Duration window, BigDecimal amount) {
  }

  record WithList(String s, List<String> entries) {
  }

  record Node(String label, Node next) {
  }

  sealed interface Shape permits Circle, Square {
  }

  record Circle(int radius) implements Shape {
  }

  record Square(Duration side) implements Shape {
  }

  record Holder(Shape shape) {
  }

  sealed interface Loose permits Fine, Bad {
  }

  record Fine(String s) implements Loose {
  }

  record Bad(Optional<String> s) implements Loose {
  }

  private static String leaf(Object value) {
    return switch (CanonicalLeafRenderer.renderLeaf(value)) {
      case Result.Success<String, Class<?>> success -> success.value();
      case Result.Failure<String, Class<?>> failure ->
          throw new AssertionError("refused " + failure.error().getName());
    };
  }

  private static Class<?> refused(Object value) {
    return switch (CanonicalLeafRenderer.renderLeaf(value)) {
      case Result.Success<String, Class<?>> success ->
          throw new AssertionError("expected a refusal, rendered " + success.value());
      case Result.Failure<String, Class<?>> failure -> failure.error();
    };
  }

  @Test
  @DisplayName("every whitelisted leaf renders with its stable text")
  void rendersLeaves() {
    assertEquals("x;y=z", leaf("x;y=z"));
    assertEquals("true", leaf(Boolean.TRUE));
    assertEquals("Q", leaf('Q'));
    assertEquals("7", leaf(7));
    assertEquals("9000000000", leaf(9_000_000_000L));
    assertEquals("12.50", leaf(new BigDecimal("12.50")));
    assertEquals("2026-12-24T08:30:00Z", leaf(Instant.parse("2026-12-24T08:30:00Z")));
    assertEquals("PT1M30S", leaf(Duration.ofSeconds(90)));
  }

  @Test
  @DisplayName("an enum renders with name(), never with an overridden toString()")
  void enumRendersWithName() {
    assertEquals("CALM", leaf(Mood.CALM));
    assertEquals("ANGRY", leaf(Mood.ANGRY));
  }

  @Test
  @DisplayName("collections, arrays, Optional, UUID and records are refused with their class")
  void refusesEverythingElse() {
    assertEquals(List.of("a").getClass(), refused(List.of("a")));
    assertEquals(byte[].class, refused(new byte[] {1}));
    assertEquals(Optional.class, refused(Optional.of("a")));
    assertEquals(UUID.class, refused(UUID.randomUUID()));
    // a record is not a leaf: the canonicaliser frames it itself
    assertEquals(Circle.class, refused(new Circle(1)));
    assertThrows(NullPointerException.class, () -> CanonicalLeafRenderer.renderLeaf(null));
  }

  @Test
  @DisplayName("isLeafType agrees with renderLeaf for declared types")
  void leafTypes() {
    for (Class<?> type : List.of(int.class, long.class, boolean.class, char.class,
        double.class, String.class, Boolean.class, Character.class, Integer.class,
        BigDecimal.class, Number.class, Mood.class, Instant.class, Duration.class)) {
      assertTrue(CanonicalLeafRenderer.isLeafType(type), type.getName());
    }
    for (Class<?> type : List.of(Object.class, List.class, Optional.class, UUID.class,
        byte[].class, Circle.class, Shape.class)) {
      assertFalse(CanonicalLeafRenderer.isLeafType(type), type.getName());
    }
  }

  @Test
  @DisplayName("isCanonicalizable follows records and sealed interfaces and refuses a List anywhere")
  void canonicalizableTypes() {
    assertTrue(CanonicalLeafRenderer.isCanonicalizable(Leaves.class));
    assertTrue(CanonicalLeafRenderer.isCanonicalizable(Node.class),
        "a record that refers to itself is decided by its other components");
    assertTrue(CanonicalLeafRenderer.isCanonicalizable(Shape.class));
    assertTrue(CanonicalLeafRenderer.isCanonicalizable(Holder.class));
    assertFalse(CanonicalLeafRenderer.isCanonicalizable(WithList.class));
    assertFalse(CanonicalLeafRenderer.isCanonicalizable(Loose.class),
        "one permitted record with an Optional component refuses the whole group");
    assertFalse(CanonicalLeafRenderer.isCanonicalizable(Object.class));
    assertFalse(CanonicalLeafRenderer.isCanonicalizable(Runnable.class),
        "an interface that is not sealed can hide any implementation");
  }
}
