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
package eu.jsentinel.jcustos.authorization.api.roles;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.StoreBackedSubjectSessionRegistry;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionCheck;
import eu.jsentinel.jcustos.session.JCustosVersionEnforcer;
import eu.jsentinel.jcustos.session.JCustosVersionEnforcer.EnforcementOutcome;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import eu.jsentinel.jcustos.session.ObservableJCustosVersionStore;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S5c (00.86.00): every role change through {@link VersionBumpingRoleAssignmentStore} raises the
 * subject's security version, so a role grant ends the subject's sessions (Architecture-WebAuthn
 * 5.5). Real stores, a real enforcer, no mocks.
 */
@DisplayName("VersionBumpingRoleAssignmentStore - role changes raise the security version (S5c)")
class VersionBumpingRoleAssignmentStoreTest {

  private static final SubjectId ALICE = new SubjectId("alice");
  private static final RoleName ADMIN = new RoleName("ADMIN");
  private static final RoleName EDITOR = new RoleName("EDITOR");
  private static final RoleAssignmentKey ALICE_ROLES =
      new RoleAssignmentKey(TenantId.DEFAULT, ALICE);
  private static final JCustosVersionKey ALICE_VERSION =
      new JCustosVersionKey(TenantId.DEFAULT, ALICE);
  private static final Instant T0 = Instant.parse("2026-12-13T10:00:00Z");

  private final InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
  private final InMemoryRoleAssignmentStore roles = new InMemoryRoleAssignmentStore();
  private final VersionBumpingRoleAssignmentStore store =
      new VersionBumpingRoleAssignmentStore(roles, versions);

  private long version() {
    return versions.current(ALICE_VERSION).value();
  }

  @Test
  @DisplayName("a role grant ends the running session: the next request is SessionStale")
  void roleGrantEndsSessions() {
    InMemorySessionStore sessions = new InMemorySessionStore();
    Clock clock = Clock.fixed(T0, ZoneOffset.UTC);
    StoreBackedSubjectSessionRegistry registry =
        new StoreBackedSubjectSessionRegistry(sessions, TenantId.DEFAULT, clock, versions);
    CollectingAudit audit = new CollectingAudit();
    JCustosVersionEnforcer enforcer =
        new JCustosVersionEnforcer(new JCustosVersionCheck(versions), audit, clock);

    registry.register(ALICE, "sid-alice");
    SessionRecord session = sessions.findById(new SessionId("sid-alice")).orElseThrow();
    assertSame(EnforcementOutcome.CONTINUE, enforcer.enforce(ALICE, TenantId.DEFAULT,
        session.securityVersionAtLogin(), "sid-alice", "/office"));

    assertTrue(store.assignRole(ALICE_ROLES, ADMIN));

    EnforcementOutcome afterGrant = enforcer.enforce(ALICE, TenantId.DEFAULT,
        session.securityVersionAtLogin(), "sid-alice", "/office");
    EnforcementOutcome.SessionStale stale =
        assertInstanceOf(EnforcementOutcome.SessionStale.class, afterGrant);
    assertEquals(JCustosVersion.INITIAL, stale.status().snapshot());
    assertEquals(new JCustosVersion(1L), stale.status().current());

    registry.register(ALICE, "sid-alice-2");
    SessionRecord fresh = sessions.findById(new SessionId("sid-alice-2")).orElseThrow();
    assertSame(EnforcementOutcome.CONTINUE, enforcer.enforce(ALICE, TenantId.DEFAULT,
        fresh.securityVersionAtLogin(), "sid-alice-2", "/office"),
        "a new sign-in after the grant is current");
  }

  @Test
  @DisplayName("a role grant reaches the version-change listeners at once (the Vaadin bridge path)")
  void roleGrantNotifiesObservableVersionStore() {
    ObservableJCustosVersionStore observable = new ObservableJCustosVersionStore(versions);
    List<JCustosVersion> heard = new ArrayList<>();
    observable.addListener((key, version) -> {
      if (key.equals(ALICE_VERSION)) {
        heard.add(version);
      }
    });
    VersionBumpingRoleAssignmentStore observed =
        new VersionBumpingRoleAssignmentStore(roles, observable);

    observed.assignRole(ALICE_ROLES, ADMIN);

    assertEquals(List.of(new JCustosVersion(1L)), heard);
  }

  @Test
  @DisplayName("assign and revoke raise the version only when they change something")
  void assignAndRevokeRaiseOnChange() {
    assertTrue(store.assignRole(ALICE_ROLES, ADMIN));
    assertEquals(1L, version());
    assertFalse(store.assignRole(ALICE_ROLES, ADMIN), "already assigned");
    assertEquals(1L, version(), "no change, no raise");

    assertTrue(store.revokeRole(ALICE_ROLES, ADMIN));
    assertEquals(2L, version(), "revokeRole raises the version");
    assertFalse(store.revokeRole(ALICE_ROLES, ADMIN), "not assigned any more");
    assertEquals(2L, version());
    assertEquals(Set.of(), store.findRoles(ALICE_ROLES));
  }

  @Test
  @DisplayName("setRoles and clearRoles raise the version every time")
  void setAndClearAlwaysRaise() {
    store.setRoles(ALICE_ROLES, Set.of(ADMIN, EDITOR));
    assertEquals(1L, version(), "setRoles raises the version");
    assertEquals(Set.of(ADMIN, EDITOR), store.findRoles(ALICE_ROLES));

    store.setRoles(ALICE_ROLES, Set.of(ADMIN, EDITOR));
    assertEquals(2L, version(), "an unchanged set raises as well");

    store.setRoles(ALICE_ROLES, null);
    assertEquals(3L, version(), "null is the empty set");
    assertEquals(Set.of(), store.findRoles(ALICE_ROLES));

    store.setRoles(ALICE_ROLES, Set.of(ADMIN));
    store.clearRoles(ALICE_ROLES);
    assertEquals(5L, version(), "clearRoles raises the version");
    store.clearRoles(ALICE_ROLES);
    assertEquals(6L, version(), "clearing an empty set raises as well");
  }

  @Test
  @DisplayName("a raise of one tenant leaves another tenant's sessions alone")
  void tenantScoped() {
    TenantId acme = TenantId.of("acme");
    store.assignRole(new RoleAssignmentKey(acme, ALICE), ADMIN);
    assertEquals(1L, versions.current(new JCustosVersionKey(acme, ALICE)).value());
    assertEquals(0L, version());
  }

  @Test
  @DisplayName("the listeners hear each change with its difference, the roles after it and the version")
  void listenersHearChanges() {
    List<RoleAssignmentChange> changes = new ArrayList<>();
    store.addListener(changes::add);
    store.addListener(changes::add);  // a second registration of another instance

    store.setRoles(ALICE_ROLES, Set.of(ADMIN));
    store.assignRole(ALICE_ROLES, EDITOR);
    store.assignRole(ALICE_ROLES, EDITOR);
    store.revokeRole(ALICE_ROLES, ADMIN);
    store.clearRoles(ALICE_ROLES);

    List<RoleAssignmentChange> once = changes.stream().distinct().toList();
    assertEquals(4, once.size(), "no change, no notification");
    assertEquals(new RoleAssignmentChange(ALICE_ROLES, RoleAssignmentChange.Operation.SET,
        Set.of(ADMIN), Set.of(), Set.of(ADMIN), new JCustosVersion(1L)), once.get(0));
    assertEquals(new RoleAssignmentChange(ALICE_ROLES, RoleAssignmentChange.Operation.ASSIGN,
        Set.of(EDITOR), Set.of(), Set.of(ADMIN, EDITOR), new JCustosVersion(2L)), once.get(1));
    assertEquals(new RoleAssignmentChange(ALICE_ROLES, RoleAssignmentChange.Operation.REVOKE,
        Set.of(), Set.of(ADMIN), Set.of(EDITOR), new JCustosVersion(3L)), once.get(2));
    assertEquals(new RoleAssignmentChange(ALICE_ROLES, RoleAssignmentChange.Operation.CLEAR,
        Set.of(), Set.of(EDITOR), Set.of(), new JCustosVersion(4L)), once.get(3));
  }

  @Test
  @DisplayName("a throwing listener is skipped; the change stands and later listeners still run")
  void throwingListenerIsSkipped() {
    List<RoleAssignmentChange> heard = new ArrayList<>();
    RoleAssignmentChangeListener failing = change -> {
      throw new IllegalStateException("listener down");
    };
    store.addListener(failing);
    store.addListener(failing);
    store.addListener(heard::add);

    assertTrue(store.assignRole(ALICE_ROLES, ADMIN));

    assertEquals(Set.of(ADMIN), store.findRoles(ALICE_ROLES));
    assertEquals(1L, version());
    assertEquals(1, heard.size());

    store.removeListener(heard::add);  // another instance: ignored
    store.removeListener(null);
    store.assignRole(ALICE_ROLES, EDITOR);
    assertEquals(2, heard.size());
  }

  @Test
  @DisplayName("a failing raise undoes the grant and rethrows - no role stays unannounced")
  void failingRaiseUndoesGrant() {
    VersionBumpingRoleAssignmentStore broken =
        new VersionBumpingRoleAssignmentStore(roles, new FailingVersionStore());
    List<RoleAssignmentChange> heard = new ArrayList<>();
    broken.addListener(heard::add);

    assertThrows(IllegalStateException.class, () -> broken.assignRole(ALICE_ROLES, ADMIN));
    assertEquals(Set.of(), roles.findRoles(ALICE_ROLES), "the grant was undone");

    roles.setRoles(ALICE_ROLES, Set.of(EDITOR));
    assertThrows(IllegalStateException.class,
        () -> broken.setRoles(ALICE_ROLES, Set.of(EDITOR, ADMIN)));
    assertEquals(Set.of(EDITOR), roles.findRoles(ALICE_ROLES),
        "only the added role is undone; the kept role stays");
    assertTrue(heard.isEmpty(), "no notification for a change without a raise");
  }

  @Test
  @DisplayName("a failing raise keeps a revocation - keeping it never widens access")
  void failingRaiseKeepsRevocation() {
    VersionBumpingRoleAssignmentStore broken =
        new VersionBumpingRoleAssignmentStore(roles, new FailingVersionStore());
    roles.setRoles(ALICE_ROLES, Set.of(ADMIN, EDITOR));

    assertThrows(IllegalStateException.class, () -> broken.revokeRole(ALICE_ROLES, ADMIN));
    assertEquals(Set.of(EDITOR), roles.findRoles(ALICE_ROLES));

    assertThrows(IllegalStateException.class, () -> broken.clearRoles(ALICE_ROLES));
    assertEquals(Set.of(), roles.findRoles(ALICE_ROLES));
  }

  @Test
  @DisplayName("concurrent grants raise the version once per change")
  void concurrentGrants() throws Exception {
    int threads = 32;
    ExecutorService pool = Executors.newFixedThreadPool(threads);
    CountDownLatch start = new CountDownLatch(1);
    try {
      List<Future<Boolean>> results = new ArrayList<>();
      for (int i = 0; i < threads; i++) {
        RoleName role = new RoleName("R" + (i % 8));
        results.add(pool.submit(() -> {
          start.await();
          return store.assignRole(ALICE_ROLES, role);
        }));
      }
      start.countDown();
      int changed = 0;
      for (Future<Boolean> result : results) {
        if (result.get(10, TimeUnit.SECONDS)) {
          changed++;
        }
      }
      assertEquals(8, changed, "eight distinct roles");
      assertEquals(8L, version(), "one raise per stored change");
      assertEquals(8, new HashSet<>(store.findRoles(ALICE_ROLES)).size());
    } finally {
      pool.shutdownNow();
    }
  }

  @Test
  @DisplayName("null arguments are refused before anything changes")
  void nullArguments() {
    assertThrows(NullPointerException.class,
        () -> new VersionBumpingRoleAssignmentStore(null, versions));
    assertThrows(NullPointerException.class,
        () -> new VersionBumpingRoleAssignmentStore(roles, null));
    assertThrows(NullPointerException.class, () -> store.assignRole(null, ADMIN));
    assertThrows(NullPointerException.class, () -> store.assignRole(ALICE_ROLES, null));
    assertThrows(NullPointerException.class, () -> store.revokeRole(ALICE_ROLES, null));
    assertThrows(NullPointerException.class, () -> store.setRoles(null, Set.of()));
    assertThrows(NullPointerException.class, () -> store.clearRoles(null));
    assertThrows(NullPointerException.class, () -> store.addListener(null));
    assertEquals(0L, version());
    assertSame(roles, store.delegate());
    assertSame(versions, store.versionStore());
  }

  /** A version store whose raise fails - a real implementation of the SPI, not a mock. */
  private static final class FailingVersionStore implements JCustosVersionStore {
    @Override
    public JCustosVersion current(JCustosVersionKey key) {
      return JCustosVersion.INITIAL;
    }

    @Override
    public JCustosVersion increment(JCustosVersionKey key) {
      throw new IllegalStateException("version store down");
    }

    @Override
    public void reset(JCustosVersionKey key) {
    }
  }

  private static final class CollectingAudit implements JCustosAuditService {
    final List<AuditEvent> published = new ArrayList<>();

    @Override
    public void publish(AuditEvent event) {
      published.add(event);
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.copyOf(published);
    }
  }
}
