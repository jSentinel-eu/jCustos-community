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
package eu.jsentinel.jcustos.audit;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static eu.jsentinel.jcustos.audit.MultiFactorAuditSamples.T0;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The {@link MultiFactorAuditEvent} group of 00.86.00 in the consumers of the core: the
 * {@link LoggingAuditSink} line, the subject filter of {@link AuditQuery}, the store, and the
 * {@link SecurityKeyRef} that keeps raw credential ids out of the trail.
 */
@DisplayName("S2a: MultiFactorAuditEvent in sink, query and store")
class MultiFactorAuditSinkTest {

  private static String log(AuditEvent event) {
    RecordingSlf4jLogger logger = new RecordingSlf4jLogger();
    new LoggingAuditSink(logger).accept(event);
    return logger.firstMessage();
  }

  @Test
  @DisplayName("the samples cover every permitted record of the group exactly once")
  void samplesCoverTheGroup() {
    Set<Class<?>> permitted = new HashSet<>(Arrays.asList(
        MultiFactorAuditEvent.class.getPermittedSubclasses()));
    Set<Class<?>> sampled = MultiFactorAuditSamples.all().stream()
        .map(Object::getClass).collect(Collectors.toSet());
    assertEquals(26, permitted.size());
    assertEquals(permitted, sampled);
    assertEquals(permitted.size(), MultiFactorAuditSamples.all().size());
    assertTrue(Arrays.asList(AuditEvent.class.getPermittedSubclasses())
        .contains(MultiFactorAuditEvent.class));
  }

  @TestFactory
  @DisplayName("the audit line carries the type and every field, scrubbed, in order")
  Stream<DynamicTest> auditLine() {
    return MultiFactorAuditSamples.all().stream().map(event -> DynamicTest.dynamicTest(
        event.getClass().getSimpleName(), () -> {
          String line = log(event);
          StringBuilder expected = new StringBuilder("AUDIT type=")
              .append(event.getClass().getSimpleName());
          event.auditFields().forEach((key, value) -> expected.append(' ').append(key)
              .append('=').append(LogFieldScrubber.scrub(value)));
          assertTrue(line.startsWith(expected.toString()), line + "\n" + expected);
          assertFalse(line.contains("sid-1"), "no raw session id: " + line);
        }));
  }

  @Test
  @DisplayName("a label with a space is scrubbed, so it cannot forge a field")
  void labelIsScrubbed() {
    String line = log(new SecurityKeyRegistered(T0, "alice", MultiFactorAuditSamples.KEY_REF,
        null, null, eu.jsentinel.jcustos.credential.webauthn.AttestationTrust.NONE, false,
        "mine subject=admin", null));
    assertTrue(line.contains("label=mine?subject=admin"), line);
    assertFalse(line.contains("aaguid="), "an absent value is left out: " + line);
  }

  @TestFactory
  @DisplayName("AuditQuery.forSubject finds every record of the group by its subject")
  Stream<DynamicTest> querySubject() {
    return MultiFactorAuditSamples.all().stream().map(event -> DynamicTest.dynamicTest(
        event.getClass().getSimpleName(), () -> {
          assertTrue(AuditQuery.forSubject("alice").matches(event));
          assertFalse(AuditQuery.forSubject("bob").matches(event));
          assertTrue(AuditQuery.ofType(event.getClass()).matches(event));
        }));
  }

  @Test
  @DisplayName("a record without subject matches no subject filter")
  void querySubjectAbsent() {
    SecurityKeySignInFailed unknown = new SecurityKeySignInFailed(T0, null, null,
        ProofUse.PASSWORDLESS, "webauthn/credential-unknown", null, null);
    assertFalse(AuditQuery.forSubject("alice").matches(unknown));
    assertTrue(AuditQuery.all().matches(unknown));
    assertFalse(unknown.auditFields().containsKey("subject"));
  }

  @Test
  @DisplayName("the in-memory store keeps and filters the group")
  void store() {
    InMemoryAuditEventStore store = new InMemoryAuditEventStore();
    List<MultiFactorAuditEvent> all = MultiFactorAuditSamples.all();
    all.forEach(event -> store.append(TenantId.DEFAULT, event));
    assertEquals(all.size(),
        store.query(TenantId.DEFAULT, AuditQuery.forSubject("alice")).size());
    assertEquals(1, store.query(TenantId.DEFAULT, AuditQuery.ofType(TotpRejected.class)).size());
  }

  @Test
  @DisplayName("the group is usable as a single case of an exhaustive switch")
  void singleCaseSwitch() {
    for (MultiFactorAuditEvent event : MultiFactorAuditSamples.all()) {
      AuditEvent asAudit = event;
      String subject = switch (asAudit) {
        case MultiFactorAuditEvent e -> e.subjectId();
        default -> "other";
      };
      assertEquals("alice", subject);
    }
  }

  @Test
  @DisplayName("SecurityKeyRef reduces a credential id to a stable reference")
  void securityKeyRef() {
    String ref = SecurityKeyRef.of(new byte[] {1, 2, 3});
    assertEquals(ref, SecurityKeyRef.of(new byte[] {1, 2, 3}));
    assertFalse(ref.equals(SecurityKeyRef.of(new byte[] {1, 2, 4})));
    assertTrue(ref.startsWith(SecurityKeyRef.PREFIX));
    assertEquals(SecurityKeyRef.PREFIX.length() + SecurityKeyRef.HEX_LENGTH, ref.length());
    assertTrue(SecurityKeyRef.isReference(ref));
    // SHA-256 of 0x010203, first eight bytes
    assertEquals("kref-039058c6f2c0cb49", ref);
    assertThrows(NullPointerException.class, () -> SecurityKeyRef.of(null));
    assertThrows(IllegalArgumentException.class, () -> SecurityKeyRef.of(new byte[0]));
  }

  @Test
  @DisplayName("SecurityKeyRef.isReference accepts only the exact shape")
  void securityKeyRefShape() {
    assertFalse(SecurityKeyRef.isReference(null));
    assertFalse(SecurityKeyRef.isReference(""));
    assertFalse(SecurityKeyRef.isReference("kref-039058c6f2c0cb4"));
    assertFalse(SecurityKeyRef.isReference("kref-039058c6f2c0cb490"));
    assertFalse(SecurityKeyRef.isReference("sref-039058c6f2c0cb49"));
    assertFalse(SecurityKeyRef.isReference("kref-039058C6f2c0cb49"));
    assertFalse(SecurityKeyRef.isReference("kref-039058g6f2c0cb49"));
    assertFalse(SecurityKeyRef.isReference("kref-/39058c6f2c0cb49"));
    assertFalse(SecurityKeyRef.isReference("kref-:39058c6f2c0cb49"));
    assertFalse(SecurityKeyRef.isReference("kref-`39058c6f2c0cb49"));
    assertTrue(SecurityKeyRef.isReference("kref-0123456789abcdef"));
  }
}
