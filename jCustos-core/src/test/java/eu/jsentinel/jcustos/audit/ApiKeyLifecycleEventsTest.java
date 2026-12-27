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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL073 (CWE-778): the issue and the revocation of an API key are events of their own. Real
 * records, the real {@link LoggingAuditSink}, {@link RingBufferAuditSink} and
 * {@link AuditQuery}; no mocks.
 */
@DisplayName("SL073 - ApiKeyIssued and ApiKeyRevoked")
class ApiKeyLifecycleEventsTest {

  private static final Instant T0 = Instant.parse("2026-12-27T10:00:00Z");
  private static final String FULL_HASH =
      "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

  private static ApiKeyIssued issued() {
    return new ApiKeyIssued(T0, "default", "alice", "root",
        ApiKeyIssued.hashPrefixOf(FULL_HASH), "ops", "admin:roles document:read",
        T0.plusSeconds(86_400));
  }

  @Test
  @DisplayName("both records are permitted subclasses of the sealed hierarchy")
  void permitted() {
    Set<Class<?>> permitted = Arrays.stream(AuditEvent.class.getPermittedSubclasses())
        .collect(Collectors.toSet());
    assertTrue(permitted.contains(ApiKeyIssued.class), permitted.toString());
    assertTrue(permitted.contains(ApiKeyRevoked.class), permitted.toString());
  }

  @Test
  @DisplayName("the hash prefix is the first eight characters; a full hash is cut to it")
  void hashPrefixOnly() {
    assertEquals("9f86d081", ApiKeyIssued.hashPrefixOf(FULL_HASH));
    assertEquals("abc", ApiKeyIssued.hashPrefixOf("abc"));
    assertEquals("9f86d081", new ApiKeyIssued(T0, "default", "alice", "root", FULL_HASH, "ops",
        "", null).keyHashPrefix());
    assertEquals("9f86d081", new ApiKeyRevoked(T0, "default", "alice", "root", FULL_HASH,
        "ops", ApiKeyRevoked.Reason.MANUAL).keyHashPrefix());
    assertThrows(IllegalArgumentException.class, () -> new ApiKeyRevoked(T0, "default", "alice",
        "root", " ", "ops", ApiKeyRevoked.Reason.MANUAL));
    assertThrows(IllegalArgumentException.class, () -> new ApiKeyIssued(T0, " ", "alice",
        "root", "9f86d081", "ops", "", null));
    assertThrows(NullPointerException.class, () -> new ApiKeyRevoked(T0, "default", "alice",
        "root", "9f86d081", "ops", null));
  }

  @Test
  @DisplayName("the audit line names subject, issuer, scopes, expiry and prefix, never the hash")
  void issuedLine() {
    RecordingSlf4jLogger logger = new RecordingSlf4jLogger();
    new LoggingAuditSink(logger).accept(issued());
    String line = logger.firstMessage();
    assertTrue(line.contains("type=ApiKeyIssued"), line);
    assertTrue(line.contains(" subject=alice"), line);
    assertTrue(line.contains("keyName=ops"), line);
    assertTrue(line.contains("keyHashPrefix=9f86d081"), line);
    assertTrue(line.contains("scopes=admin:roles"), line);
    assertTrue(line.contains("expiresAt=2026-12-28T10:00:00Z"), line);
    assertTrue(line.contains("by=root"), line);
    assertFalse(line.contains(FULL_HASH), line);
  }

  @Test
  @DisplayName("the revocation line carries its reason")
  void revokedLine() {
    RecordingSlf4jLogger logger = new RecordingSlf4jLogger();
    new LoggingAuditSink(logger).accept(new ApiKeyRevoked(T0, "default", "alice", "root",
        "9f86d081", "ops", ApiKeyRevoked.Reason.ISSUER_RIGHTS_LOST));
    String line = logger.firstMessage();
    assertTrue(line.contains("type=ApiKeyRevoked"), line);
    assertTrue(line.contains("reason=ISSUER_RIGHTS_LOST"), line);
    assertTrue(line.contains("keyHashPrefix=9f86d081"), line);
  }

  @Test
  @DisplayName("both are privileged in the ring buffer and found by subject")
  void ringBufferAndQuery() {
    assertTrue(RingBufferAuditSink.isPrivileged(issued()));
    assertTrue(RingBufferAuditSink.isPrivileged(new ApiKeyRevoked(T0, "default", "alice",
        null, "9f86d081", null, ApiKeyRevoked.Reason.MANUAL)));
    assertTrue(AuditQuery.forSubject("alice").matches(issued()));
    assertFalse(AuditQuery.forSubject("root").matches(issued()));
    RingBufferAuditSink sink = new RingBufferAuditSink(1, 4);
    sink.accept(issued());
    // ordinary noise cannot push the issue out of the buffer
    for (int i = 0; i < 10; i++) {
      sink.accept(new AccessDenied(T0, null, "/x", "r"));
    }
    List<AuditEvent> found = sink.query(AuditQuery.forSubject("alice"));
    assertEquals(List.of(issued()), found);
  }
}
