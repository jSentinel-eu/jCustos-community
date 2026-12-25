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
package eu.jsentinel.jcustos.admin.cli;

import eu.jsentinel.jcustos.admin.emergency.EmergencyAccessBackend;
import eu.jsentinel.jcustos.admin.emergency.EmergencyAccessService;
import eu.jsentinel.jcustos.admin.emergency.EmergencyAccountLookup;
import eu.jsentinel.jcustos.admin.emergency.EmergencyAlarm;
import eu.jsentinel.jcustos.admin.emergency.EmergencyTestBackend;
import eu.jsentinel.jcustos.audit.AuditEnvelope;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.EmergencyAccessIssued;
import eu.jsentinel.jcustos.audit.EmergencyAccessRejected;
import eu.jsentinel.jcustos.audit.InMemoryAuditEventStore;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.MultiFactorAuditEvent;
import eu.jsentinel.jcustos.audit.StoreBackedJCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyAccessStore;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyPukFormat;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;
import java.util.regex.Matcher;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC011 (00.87.00): the host command audits the emergency access of a tenant in the audit
 * service of that tenant - the one {@link EmergencyAccessBackend#audit(TenantId)} returns for
 * {@code --tenant} - and every record carries the tenant. Two real
 * {@link StoreBackedJCustosAuditService}s over one real {@link InMemoryAuditEventStore}, the
 * real file store of the PUK, real PBKDF2, the real command line. No mocks.
 */
@DisplayName("SC011 - JCustosAdminCli audits in the tenant of --tenant")
class JCustosAdminCliTenantAuditTest {

  static final TenantId TENANT_A = TenantId.of("tenant-a");
  static final TenantId TENANT_B = TenantId.of("tenant-b");

  @TempDir
  Path data;

  EmergencyTestBackend real;
  final InMemoryAuditEventStore auditStore = new InMemoryAuditEventStore();
  final Map<TenantId, JCustosAuditService> trails = Map.of(
      TENANT_A, new StoreBackedJCustosAuditService(auditStore, TENANT_A),
      TENANT_B, new StoreBackedJCustosAuditService(auditStore, TENANT_B));
  final List<String> alarms = new CopyOnWriteArrayList<>();
  final ByteArrayOutputStream outBytes = new ByteArrayOutputStream();
  final PrintStream out = new PrintStream(outBytes, true, StandardCharsets.UTF_8);
  final PrintStream err = new PrintStream(new ByteArrayOutputStream(), true,
      StandardCharsets.UTF_8);
  String typedPuk = "";

  @BeforeEach
  void setUp() {
    real = new EmergencyTestBackend(data.resolve("data")).administrator("bob");
  }

  /**
   * A multi-tenant backend over the real test backend: default tenant {@code tenant-a}, the
   * audit service per tenant as {@code perTenant} answers it; {@code null} keeps the default
   * {@link EmergencyAccessBackend#audit(TenantId)}.
   */
  EmergencyAccessBackend backend(Function<TenantId, JCustosAuditService> perTenant) {
    EmergencyAccessBackend multiTenant = new EmergencyAccessBackend() {
      @Override
      public TenantId defaultTenant() {
        return TENANT_A;
      }

      @Override
      public String rpId() {
        return real.rpId();
      }

      @Override
      public EmergencyAccessStore emergencyAccessStore() {
        return real.emergencyAccessStore();
      }

      @Override
      public EnrolmentLinkStore enrolmentLinks() {
        return real.enrolmentLinks();
      }

      @Override
      public EmergencyAccountLookup accounts() {
        return real.accounts();
      }

      @Override
      public SecurityKeyPolicyEvaluator securityKeyPolicy() {
        return real.securityKeyPolicy();
      }

      @Override
      public PasswordHashingService pukHashing() {
        return real.pukHashing();
      }

      @Override
      public JCustosAuditService audit() {
        return trails.get(TENANT_A);
      }

      @Override
      public JCustosAuditService audit(TenantId tenant) {
        return perTenant == null ? EmergencyAccessBackend.super.audit(tenant)
            : perTenant.apply(tenant);
      }

      @Override
      public EmergencyAlarm alarm() {
        return (tenant, record) -> alarms.add(tenant.value() + ":"
            + record.getClass().getSimpleName());
      }

      @Override
      public Clock clock() {
        return real.clock();
      }

      @Override
      public Optional<String> enrolmentUrlOf(String token) {
        return real.enrolmentUrlOf(token);
      }
    };
    return multiTenant;
  }

  int run(EmergencyAccessBackend backend, String... args) {
    PukReader reader = prompt -> PukReader.from(new ByteArrayInputStream(
        (typedPuk + "\n").getBytes(StandardCharsets.UTF_8)), err).read(prompt);
    return new JCustosAdminCli(backend, reader, out, err, EmergencyTestBackend.HOST).run(args);
  }

  String out() {
    return outBytes.toString(StandardCharsets.UTF_8);
  }

  List<AuditEvent> trail(TenantId tenant) {
    return auditStore.query(tenant, AuditQuery.all()).stream().map(AuditEnvelope::event)
        .toList();
  }

  /** Sets up the PUK of tenant-b, tries a wrong one and then issues a link with the right one. */
  String wrongThenRight(EmergencyAccessBackend backend, int expectedExitOfRight) {
    assertEquals(JCustosAdminCli.EXIT_OK,
        run(backend, JCustosAdminCli.COMMAND_SET_UP, "--tenant", "tenant-b"));
    String puk = JCustosAdminCliTest.lastPuk(out());
    // a well-formed PUK that is not the one of tenant-b
    typedPuk = JCustosAdminCliTest.lastPuk(
        new String(EmergencyPukFormat.generate(new SecureRandom()).asChars()));
    assertEquals(JCustosAdminCli.EXIT_REFUSED, run(backend, JCustosAdminCli.COMMAND_ENROLMENT,
        "--tenant", "tenant-b", "--account", "bob"));
    typedPuk = puk;
    outBytes.reset();
    assertEquals(expectedExitOfRight, run(backend, JCustosAdminCli.COMMAND_ENROLMENT,
        "--tenant", "tenant-b", "--account", "bob"));
    return puk;
  }

  @Test
  @DisplayName("refusal and issue for tenant-b land in the trail of tenant-b only")
  void perTenantBackend() {
    wrongThenRight(backend(trails::get), JCustosAdminCli.EXIT_OK);

    List<AuditEvent> trailB = trail(TENANT_B);
    assertEquals(2, trailB.size(), trailB.toString());
    EmergencyAccessRejected rejected = (EmergencyAccessRejected) trailB.get(0);
    assertEquals(EmergencyAccessRejected.Reason.PUK_INVALID, rejected.reason());
    assertEquals("tenant-b", rejected.auditFields().get("tenant"));
    EmergencyAccessIssued issued = (EmergencyAccessIssued) trailB.get(1);
    assertEquals("tenant-b", issued.auditFields().get("tenant"));
    assertEquals("bob", issued.subjectId());
    assertEquals(List.of(), trail(TENANT_A), "nothing lands in the trail of tenant-a");
    assertEquals(List.of("tenant-b:EmergencyAccessRejected", "tenant-b:EmergencyAccessIssued"),
        alarms);
  }

  @Test
  @DisplayName("a backend without audit(TenantId) keeps its one service, the records name tenant-b")
  void singleServiceBackend_recordsCarryTenant() {
    wrongThenRight(backend(null), JCustosAdminCli.EXIT_OK);

    List<AuditEvent> trailA = trail(TENANT_A);
    assertEquals(2, trailA.size(), trailA.toString());
    for (AuditEvent event : trailA) {
      assertEquals("tenant-b", ((MultiFactorAuditEvent) event).auditFields().get("tenant"));
    }
    assertEquals(List.of(), trail(TENANT_B));
  }

  @Test
  @DisplayName("an audit service that cannot be resolved changes no exit code and no alarm")
  void unresolvedAudit_sameOutcome() {
    PrintStream original = System.err;
    ByteArrayOutputStream log = new ByteArrayOutputStream();
    String puk;
    try {
      System.setErr(new PrintStream(log, true, StandardCharsets.UTF_8));
      puk = wrongThenRight(backend(tenant -> {
        throw new IllegalStateException("no audit trail for " + tenant.value());
      }), JCustosAdminCli.EXIT_OK);
    } finally {
      System.setErr(original);
    }
    String logged = log.toString(StandardCharsets.UTF_8);
    assertTrue(logged.contains(EmergencyAccessService.AUDIT_UNRESOLVED), logged);
    assertTrue(logged.contains("IllegalStateException"), logged);
    assertEquals(List.of("tenant-b:EmergencyAccessRejected", "tenant-b:EmergencyAccessIssued"),
        alarms);
    assertEquals(List.of(), trail(TENANT_A));
    assertEquals(List.of(), trail(TENANT_B));
    Matcher link = JCustosAdminCliTest.LINK.matcher(out());
    assertTrue(link.find(), out());
    for (String secret : List.of(puk, puk.replace("-", ""), link.group(1),
        JCustosAdminCliTest.lastPuk(out()))) {
      assertFalse(logged.contains(secret), "a secret reached the log");
    }
  }
}
