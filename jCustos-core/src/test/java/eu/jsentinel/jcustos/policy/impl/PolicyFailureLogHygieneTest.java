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
package eu.jsentinel.jcustos.policy.impl;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.policy.api.PolicyContext;
import eu.jsentinel.jcustos.policy.api.ResourcePredicates;
import eu.jsentinel.jcustos.policy.api.ResourceRef;
import eu.jsentinel.jcustos.policy.spi.ResourceResolver;
import eu.jsentinel.jcustos.policy.spi.ResourceResolverRegistry;
import eu.jsentinel.jcustos.policy.spi.StoredTenant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RF02 (CWE-532, CWE-117): the WARN lines written when a resource resolver or the audit sink
 * fails carry the exception class only - never its message or stack trace - and the
 * request-supplied resource identifiers scrubbed of line separators.
 *
 * <p>The log output is the real slf4j-simple output, captured by redirecting {@code System.err}.
 */
class PolicyFailureLogHygieneTest {

  /** A message such as a JDBC driver might produce: it quotes a secret and forges a line. */
  private static final String LEAKING_MESSAGE = "secret=s3cr3t\nFORGED driver line";
  private static final String SECRET = "s3cr3t";
  private static final String FORGED_ID = "42\r\nFORGED log line";

  private InMemoryPolicyRegistry policies;

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
    policies = new InMemoryPolicyRegistry();
    JCustosServiceResolver.setPolicyRegistry(policies);
    JCustosServiceResolver.setJCustosAuditService(new SilentAuditSink());
  }

  @AfterEach
  void tearDown() {
    JCustosServiceResolver.resetAll();
  }

  /** A resolver whose backing store fails with a message that must not reach the log. */
  private static final class FailingDocuments implements ResourceResolver<String> {
    @Override
    public String resourceType() {
      return "document";
    }

    @Override
    public Optional<String> resolve(String id) {
      throw new IllegalStateException(LEAKING_MESSAGE);
    }

    @Override
    public Map<String, Object> attributes(String resource) {
      return Map.of();
    }
  }

  /** An application registry whose backing store fails with a message that must not leak. */
  private static final class FailingRegistry implements ResourceResolverRegistry {
    @Override
    public void register(ResourceResolver<?> resolver) {
      // the store is down
    }

    @Override
    public Optional<ResourceResolver<?>> find(String resourceType) {
      return Optional.empty();
    }

    @Override
    public Optional<Map<String, Object>> resolveAttributes(ResourceRef ref) {
      throw new IllegalStateException(LEAKING_MESSAGE);
    }
  }

  private static final class SilentAuditSink implements JCustosAuditService {
    @Override
    public void publish(AuditEvent event) {
      // the tests here look at the log, not at the events
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.of();
    }
  }

  /** An audit sink whose failure message quotes the event it could not store. */
  private static final class LeakingAuditSink implements JCustosAuditService {
    @Override
    public void publish(AuditEvent event) {
      throw new IllegalStateException("cannot store " + event + " " + LEAKING_MESSAGE);
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.of();
    }
  }

  private static InMemoryResourceResolverRegistry registerFailingDocuments() {
    InMemoryResourceResolverRegistry resources = new InMemoryResourceResolverRegistry();
    resources.register(new FailingDocuments());
    JCustosServiceResolver.setResourceResolverRegistry(resources);
    return resources;
  }

  private static AccessContext ctxFor(ResourceRef ref) {
    Map<String, Object> attributes = new HashMap<>();
    attributes.put(ResourceRef.ATTRIBUTE_KEY, ref);
    return new AccessContext(
        Optional.of(new JCustosSubject("u-secret-subject", "alice", Set.of(), Set.of())),
        "rest-endpoint", "/documents", "read", attributes);
  }

  private static void assertCleanWarnLine(String stderr) {
    assertFalse(stderr.isBlank(), "a WARN line is expected");
    assertFalse(stderr.contains(SECRET), "the exception message reached the log: " + stderr);
    assertTrue(stderr.contains(IllegalStateException.class.getName()),
        "the exception class names the failure: " + stderr);
    for (String line : stderr.split("\\R")) {
      assertFalse(line.startsWith("FORGED"), "a forged log line: " + stderr);
      assertFalse(line.startsWith("\tat "), "a stack trace reached the log: " + stderr);
    }
  }

  @Test
  @DisplayName("RF02: a throwing registry leaves a WARN line without message, trace or raw id")
  void resolverFailureIsLoggedWithoutMessageAndScrubbedId() {
    // ER32: the in-memory registry no longer throws for a throwing resolver, so the evaluator's
    // own guard is exercised with an application registry that does
    JCustosServiceResolver.setResourceResolverRegistry(new FailingRegistry());
    AtomicReference<PolicyContext> seen = new AtomicReference<>();
    policies.register(Policy.named("p").allowIf(ctx -> {
      seen.set(ctx);
      return false;
    }).deny("no").build());

    String stderr = captureStdErr(() -> {
      AuthorizationDecision decision = new RequiresPolicyEvaluator().evaluate(
          ctxFor(new ResourceRef("document", FORGED_ID, TenantId.of("acme"))), "p");
      assertEquals(new AuthorizationDecision.Forbidden(
          RequiresPolicyEvaluator.REASON_RESOURCE_NOT_FOUND), decision);
      return null;
    });

    assertCleanWarnLine(stderr);
    assertTrue(stderr.contains("42??FORGED?log?line"), "the id is logged scrubbed: " + stderr);
    assertNull(seen.get(), "SC064: the policy is not consulted when the registry fails");
  }

  @Test
  @DisplayName("ER32/SC010: a throwing resolver is refused as not found before the policy runs, and logs no raw id")
  void ownerPredicateOverThrowingResolverIsForbidden() {
    InMemoryResourceResolverRegistry resources = registerFailingDocuments();
    AtomicReference<PolicyContext> seen = new AtomicReference<>();
    policies.register(Policy.named("owner")
        .denyIf(ctx -> {
          seen.set(ctx);
          return false;
        })
        .allowIf(ResourcePredicates.ownerMatchesSubject("document", "ownerId"))
        .deny("not the owner").build());

    String stderr = captureStdErr(() -> {
      AuthorizationDecision decision = new RequiresPolicyEvaluator().evaluate(
          ctxFor(new ResourceRef("document", FORGED_ID, TenantId.of("acme"))), "owner");
      assertEquals(new AuthorizationDecision.Forbidden(
          RequiresPolicyEvaluator.REASON_RESOURCE_NOT_FOUND), decision);
      return null;
    });

    assertCleanWarnLine(stderr);
    assertNull(seen.get(), "c129/x06: the policy no longer runs without the resource's attributes");

    String registryLine = captureStdErr(() -> {
      assertTrue(resources.resolveAttributes(
          new ResourceRef("document", FORGED_ID, TenantId.of("acme"))).isEmpty());
      return null;
    });
    assertCleanWarnLine(registryLine);
    assertTrue(registryLine.contains("failed to resolve the attributes"),
        "the registry names the failure: " + registryLine);
    for (String line : registryLine.split("\\R")) {
      if (line.contains("failed to resolve the attributes")) {
        assertFalse(line.contains("42"), "the registry line carries no id: " + line);
      }
    }
  }

  @Test
  @DisplayName("RF02: a throwing audit sink leaves a WARN line without the event or the message")
  void auditFailureIsLoggedWithoutMessage() {
    JCustosServiceResolver.setJCustosAuditService(new LeakingAuditSink());
    policies.register(Policy.named("p").allowIf(c -> true).build());

    String stderr = captureStdErr(() -> {
      // an unknown name with CR/LF, as JCustosEnforcer.requirePolicy(..) may receive it
      AuthorizationDecision decision = new RequiresPolicyEvaluator().evaluate(
          ctxFor(new ResourceRef("document", "42")), "p\nFORGED policy");
      assertInstanceOf(AuthorizationDecision.Forbidden.class, decision);
      return null;
    });

    assertCleanWarnLine(stderr);
    assertFalse(stderr.contains("u-secret-subject"), "the event reached the log: " + stderr);
    assertTrue(stderr.contains("p?FORGED?policy"), "the policy name is scrubbed: " + stderr);
  }

  @Test
  @DisplayName("RF02: resolveTenant with a throwing resolver logs the class and the scrubbed id only")
  void storedTenantFailureIsLoggedWithoutMessage() {
    InMemoryResourceResolverRegistry resources = registerFailingDocuments();

    AtomicReference<StoredTenant> stored = new AtomicReference<>();
    String stderr = captureStdErr(() -> {
      stored.set(resources.resolveTenant(
          new ResourceRef("document", FORGED_ID, TenantId.of("acme"))));
      return null;
    });

    assertInstanceOf(StoredTenant.NotFound.class, stored.get());
    assertCleanWarnLine(stderr);
    assertTrue(stderr.contains("42??FORGED?log?line"), "the id is logged scrubbed: " + stderr);
  }

  private static String captureStdErr(Supplier<Void> action) {
    PrintStream original = System.err;
    ByteArrayOutputStream buffer = new ByteArrayOutputStream();
    System.setErr(new PrintStream(buffer, true, StandardCharsets.UTF_8));
    try {
      action.get();
      return buffer.toString(StandardCharsets.UTF_8);
    } finally {
      System.setErr(original);
    }
  }
}
