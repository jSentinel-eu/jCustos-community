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

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.EventId;
import eu.jsentinel.jcustos.events.api.EventMetadata;
import eu.jsentinel.jcustos.events.api.JCustosEvent;
import eu.jsentinel.jcustos.events.api.JCustosEventSeverity;
import eu.jsentinel.jcustos.events.types.LoginSucceededEvent;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.lang.reflect.Constructor;
import java.lang.reflect.RecordComponent;
import java.net.URISyntaxException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER59 architecture check: every record the two reflection canonicalisers are
 * handed is built from types on the shared whitelist of
 * {@link CanonicalLeafRenderer}. It walks every permitted subclass of
 * {@link AuditEvent}, through the sealed sub-groups, and every record in
 * {@code eu.jsentinel.jcustos.events.types}, and canonicalises one generated
 * sample of each event record. A new record with a {@code List},
 * {@code Optional} or {@code UUID} component fails here at build time instead
 * of falling out of the signed stream or the audit chain at run time. Real
 * records and the real canonicaliser; no mocks.
 */
@DisplayName("ER59: every audit and event record passes the shared canonicalisation whitelist")
class CanonicalWhitelistArchitectureTest {

  private static final String EVENT_TYPES_PACKAGE = "eu.jsentinel.jcustos.events.types";
  private static final String METADATA_COMPONENT = "metadata";
  private static final Instant AT = Instant.parse("2026-12-24T08:30:00Z");

  /** Every record reachable from {@link AuditEvent}, sealed sub-groups resolved. */
  static List<Class<?>> auditEventRecords() {
    Set<Class<?>> records = new LinkedHashSet<>();
    collectPermittedRecords(AuditEvent.class, records);
    return List.copyOf(records);
  }

  private static void collectPermittedRecords(Class<?> type, Set<Class<?>> records) {
    for (Class<?> permitted : type.getPermittedSubclasses()) {
      if (permitted.isRecord()) {
        records.add(permitted);
      } else if (permitted.isSealed()) {
        collectPermittedRecords(permitted, records);
      } else {
        throw new AssertionError(permitted.getName()
            + " is neither a record nor a sealed group - the canonicaliser cannot render it");
      }
    }
  }

  /** Every top-level record class of the events.types package, read from the compiled classes. */
  static List<Class<?>> eventTypeRecords() throws IOException, URISyntaxException,
      ClassNotFoundException {
    // the main class directory, found through one of its classes: the test
    // classes carry a package of the same name
    URL location = LoginSucceededEvent.class.getProtectionDomain().getCodeSource().getLocation();
    assertTrue("file".equals(location.getProtocol()) && location.getPath().endsWith("/"),
        "the events.types package must be read from a class directory, was " + location);
    Path directory = Path.of(location.toURI()).resolve(EVENT_TYPES_PACKAGE.replace('.', '/'));
    List<Class<?>> records = new ArrayList<>();
    try (Stream<Path> files = Files.list(directory)) {
      for (Path file : files.sorted(Comparator.comparing(Path::toString)).toList()) {
        String name = file.getFileName().toString();
        if (!name.endsWith(".class") || name.contains("$") || name.equals("package-info.class")) {
          continue;
        }
        Class<?> type = Class.forName(EVENT_TYPES_PACKAGE + "."
            + name.substring(0, name.length() - ".class".length()));
        if (type.isRecord()) {
          records.add(type);
        }
      }
    }
    return records;
  }

  @Test
  @DisplayName("the walk finds the audit records of the sealed sub-groups and the event records")
  void walkIsComplete() throws Exception {
    List<Class<?>> audit = auditEventRecords();
    assertTrue(audit.size() > AuditEvent.class.getPermittedSubclasses().length,
        "the sealed sub-groups (MultiFactorAuditEvent) must be resolved to their records");
    assertTrue(audit.stream().noneMatch(Class::isInterface));
    List<Class<?>> events = eventTypeRecords();
    assertTrue(events.size() >= 70, "expected the framework event records, found "
        + events.size());
    assertTrue(events.stream().allMatch(JCustosEvent.class::isAssignableFrom),
        "every record in events.types is a JCustosEvent");
  }

  @TestFactory
  @DisplayName("every component of every AuditEvent record is on the whitelist")
  Stream<DynamicTest> auditEventComponentsAreWhitelisted() {
    return auditEventRecords().stream().map(type -> DynamicTest.dynamicTest(
        type.getSimpleName(), () -> assertComponentsWhitelisted(type, false)));
  }

  @TestFactory
  @DisplayName("every component of every events.types record is on the whitelist")
  Stream<DynamicTest> eventComponentsAreWhitelisted() throws Exception {
    return eventTypeRecords().stream().map(type -> DynamicTest.dynamicTest(
        type.getSimpleName(), () -> assertComponentsWhitelisted(type, true)));
  }

  @TestFactory
  @DisplayName("every events.types record canonicalises: one attribute per non-null component")
  Stream<DynamicTest> everyEventRecordCanonicalises() throws Exception {
    RecordReflectionCanonicalizer canonicalizer = new RecordReflectionCanonicalizer();
    return eventTypeRecords().stream().map(type -> DynamicTest.dynamicTest(
        type.getSimpleName(), () -> {
          JCustosEvent event = (JCustosEvent) sample(type);
          CanonicalJCustosEventPayload payload = canonicalizer.canonicalize(event);
          Set<String> expected = new LinkedHashSet<>();
          for (RecordComponent component : type.getRecordComponents()) {
            if (!METADATA_COMPONENT.equals(component.getName())
                && component.getAccessor().invoke(event) != null) {
              expected.add(component.getName());
            }
          }
          assertEquals(expected, payload.attributes().keySet(), type.getName());
          byte[] encoded = new CanonicalJsonPayloadCodec().encode(payload);
          assertFalse(new String(encoded, StandardCharsets.UTF_8)
              .contains("@"), "no identity hash in the payload of " + type.getName());
        }));
  }

  private static void assertComponentsWhitelisted(Class<?> type, boolean skipMetadata) {
    for (RecordComponent component : type.getRecordComponents()) {
      if (skipMetadata && METADATA_COMPONENT.equals(component.getName())) {
        // the canonicaliser leaves it out; its fields are the standard payload fields
        continue;
      }
      assertTrue(CanonicalLeafRenderer.isCanonicalizable(component.getType()),
          type.getName() + "." + component.getName() + " has type "
              + component.getGenericType().getTypeName()
              + ", which the canonicalisers refuse - extend CanonicalLeafRenderer deliberately"
              + " or choose a whitelisted type");
    }
  }

  /**
   * A sample instance of a record built from synthetic values per declared
   * component type: the canonical constructor validates them as it would any
   * other caller's.
   */
  static Object sample(Class<?> type) throws ReflectiveOperationException {
    RecordComponent[] components = type.getRecordComponents();
    Class<?>[] parameterTypes = new Class<?>[components.length];
    Object[] arguments = new Object[components.length];
    for (int i = 0; i < components.length; i++) {
      parameterTypes[i] = components[i].getType();
      arguments[i] = sampleValue(components[i].getType(), components[i].getName());
    }
    Constructor<?> constructor = type.getDeclaredConstructor(parameterTypes);
    constructor.setAccessible(true);
    return constructor.newInstance(arguments);
  }

  private static Object sampleValue(Class<?> type, String name)
      throws ReflectiveOperationException {
    if (type == EventMetadata.class) {
      return new EventMetadata(EventId.of("evt-arch-1"), TenantId.of("acme"),
          SubjectId.of("alice"), AT, JCustosEventSeverity.INFO);
    }
    if (type == String.class) {
      return "sample-" + name;
    }
    if (type == int.class || type == Integer.class) {
      return 1;
    }
    if (type == long.class || type == Long.class) {
      return 1L;
    }
    if (type == boolean.class || type == Boolean.class) {
      return true;
    }
    if (type == char.class || type == Character.class) {
      return 'x';
    }
    if (type == double.class || type == Double.class) {
      return 1.0d;
    }
    if (type == Instant.class) {
      return AT;
    }
    if (type == Duration.class) {
      return Duration.ofMinutes(1);
    }
    if (type.isEnum()) {
      return type.getEnumConstants()[0];
    }
    if (type.isRecord()) {
      return sample(type);
    }
    throw new AssertionError("no sample value for " + type.getName() + " (" + name + ")");
  }
}
