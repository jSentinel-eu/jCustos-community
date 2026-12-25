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
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.lang.reflect.RecordComponent;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.Objects;
import java.util.Set;

/**
 * The one whitelist of value types that may appear in a canonicalised record,
 * and the one rendering of its leaf values (ER59). Both reflection
 * canonicalisers — {@link RecordReflectionCanonicalizer} for the event bus and
 * {@code AuditEventCanonicalizer} of the enterprise audit chain — render their
 * leaves here, so a value has the same text in an event payload and in an
 * audit chain entry. Each canonicaliser keeps its own framing of records (the
 * length-prefixed nested-record form of the event bus, the JSON object of the
 * audit chain): the framing is part of payload formats that are already
 * signed and chained and therefore stays byte-stable.
 *
 * <p>Leaf types and their text, each stable across JVMs and restarts:
 * <ul>
 *   <li>{@link String}: verbatim;</li>
 *   <li>{@link Boolean}, {@link Character} and every {@link Number}:
 *       {@code toString()};</li>
 *   <li>an enum constant: {@link Enum#name()} — never {@code toString()},
 *       which an enum may override;</li>
 *   <li>{@link Instant} and {@link Duration}: their ISO-8601
 *       {@code toString()}.</li>
 * </ul>
 * Records are not leaves: the canonicaliser frames them and renders their
 * components recursively. Every other type — arrays, collections,
 * {@code Optional}, {@code UUID}, arbitrary objects — is refused, because its
 * text is an identity hash, depends on iteration order or is simply not
 * reviewed for stability; a silent rendering would change the signed or
 * chained bytes and break verification.
 *
 * <p>{@link #isCanonicalizable(Class)} applies the same whitelist to declared
 * types, so a test can prove for a whole record hierarchy that no component
 * would be refused at run time.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class CanonicalLeafRenderer {

  private CanonicalLeafRenderer() {
  }

  /**
   * Renders one non-null leaf value.
   *
   * @param value the value; non-null
   * @return the canonical text of the value, or as failure the class of a
   *     value that is not a whitelisted leaf — a record included, which the
   *     caller frames itself
   * @throws NullPointerException when {@code value} is {@code null}; how a
   *     missing value is represented is the canonicaliser's concern
   */
  public static Result<String, Class<?>> renderLeaf(Object value) {
    Objects.requireNonNull(value, "value");
    return switch (value) {
      case String s -> Result.success(s);
      case Boolean b -> Result.success(b.toString());
      case Character c -> Result.success(c.toString());
      case Number n -> Result.success(n.toString());
      case Enum<?> constant -> Result.success(constant.name());
      case Instant instant -> Result.success(instant.toString());
      case Duration duration -> Result.success(duration.toString());
      default -> Result.failure(value.getClass());
    };
  }

  /**
   * Whether values of the declared type are whitelisted leaves: a primitive,
   * {@link String}, {@link Boolean}, {@link Character}, a {@link Number}, an
   * enum, {@link Instant} or {@link Duration}.
   *
   * @param type the declared type; non-null
   * @return {@code true} for a leaf type
   */
  public static boolean isLeafType(Class<?> type) {
    Objects.requireNonNull(type, "type");
    return type.isPrimitive()
        || type == String.class
        || type == Boolean.class
        || type == Character.class
        || Number.class.isAssignableFrom(type)
        || Enum.class.isAssignableFrom(type)
        || type == Instant.class
        || type == Duration.class;
  }

  /**
   * Whether every value of the declared type can be canonicalised: a leaf type
   * ({@link #isLeafType(Class)}), a record whose components are all of
   * canonicalisable types, or a sealed interface whose permitted subclasses
   * all are. A record type that refers to itself is accepted once its other
   * components are.
   *
   * @param type the declared type; non-null
   * @return {@code true} when no value of the type is refused by the
   *     canonicalisers
   */
  public static boolean isCanonicalizable(Class<?> type) {
    Objects.requireNonNull(type, "type");
    return isCanonicalizable(type, new HashSet<>());
  }

  private static boolean isCanonicalizable(Class<?> type, Set<Class<?>> visiting) {
    if (isLeafType(type)) {
      return true;
    }
    if (!visiting.add(type)) {
      // already being checked further up: its verdict is decided there
      return true;
    }
    if (type.isRecord()) {
      for (RecordComponent component : type.getRecordComponents()) {
        if (!isCanonicalizable(component.getType(), visiting)) {
          return false;
        }
      }
      return true;
    }
    if (type.isInterface() && type.isSealed()) {
      for (Class<?> permitted : type.getPermittedSubclasses()) {
        if (!isCanonicalizable(permitted, visiting)) {
          return false;
        }
      }
      return true;
    }
    return false;
  }
}
