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

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC022: the audit tenant scope a producer opens around its publish call. Nesting, restoring,
 * the detached scope and the reset of the calling thread.
 */
@DisplayName("SC022 - AuditTenant scopes")
class AuditTenantTest {

  private static final TenantId ACME = TenantId.of("acme");
  private static final TenantId EVIL = TenantId.of("evil");

  @AfterEach
  void reset() {
    AuditTenant.resetCurrentThread();
  }

  @Test
  @DisplayName("outside a scope no tenant is current")
  void emptyOutsideAScope() {
    assertEquals(Optional.empty(), AuditTenant.current());
  }

  @Test
  @DisplayName("scopes nest; closing the inner one restores the outer tenant")
  void scopesNest() {
    try (AuditTenant.Scope outer = AuditTenant.open(ACME)) {
      assertEquals(Optional.of(ACME), AuditTenant.current());
      try (AuditTenant.Scope inner = AuditTenant.open(EVIL)) {
        assertEquals(Optional.of(EVIL), AuditTenant.current());
        assertEquals(EVIL, inner.tenant());
      }
      assertEquals(Optional.of(ACME), AuditTenant.current());
      assertTrue(outer.isOpen());
    }
    assertEquals(Optional.empty(), AuditTenant.current());
  }

  @Test
  @DisplayName("run makes the tenant current for the action and restores it, also on a throw")
  void runRestores() {
    AtomicReference<Optional<TenantId>> seen = new AtomicReference<>();
    try (AuditTenant.Scope ignored = AuditTenant.open(ACME)) {
      AuditTenant.run(EVIL, () -> seen.set(AuditTenant.current()));
      assertEquals(Optional.of(EVIL), seen.get());
      assertEquals(Optional.of(ACME), AuditTenant.current());
      assertThrows(IllegalStateException.class, () -> AuditTenant.run(EVIL, () -> {
        throw new IllegalStateException("sink failed");
      }));
      assertEquals(Optional.of(ACME), AuditTenant.current(), "restored after the throw");
    }
  }

  @Test
  @DisplayName("withoutTenant hides the surrounding tenant and restores it")
  void withoutTenantDetaches() {
    try (AuditTenant.Scope ignored = AuditTenant.open(ACME)) {
      Optional<TenantId> inside = AuditTenant.withoutTenant(AuditTenant::current);
      assertEquals(Optional.empty(), inside);
      assertEquals(Optional.of(ACME), AuditTenant.current());
    }
  }

  @Test
  @DisplayName("closing an outer scope first ends the inner one")
  void closingOuterEndsInner() {
    AuditTenant.Scope outer = AuditTenant.open(ACME);
    AuditTenant.Scope inner = AuditTenant.open(EVIL);
    outer.close();
    assertFalse(inner.isOpen());
    assertEquals(Optional.empty(), AuditTenant.current());
    inner.close();
    assertEquals(Optional.empty(), AuditTenant.current());
  }

  @Test
  @DisplayName("JCustosServiceResolver.resetAll() ends the scopes of the calling thread")
  void resetAllEndsTheScopes() {
    AuditTenant.Scope scope = AuditTenant.open(ACME);
    JCustosServiceResolver.resetAll();
    assertEquals(Optional.empty(), AuditTenant.current());
    assertFalse(scope.isOpen());
  }

  @Test
  @DisplayName("a scope is not visible on another thread")
  void threadConfined() throws InterruptedException {
    AtomicReference<Optional<TenantId>> other = new AtomicReference<>();
    try (AuditTenant.Scope ignored = AuditTenant.open(ACME)) {
      Thread thread = Thread.ofVirtual().start(() -> other.set(AuditTenant.current()));
      thread.join();
    }
    assertEquals(Optional.empty(), other.get());
  }

  @Test
  @DisplayName("a null tenant is refused")
  void nullRefused() {
    assertThrows(NullPointerException.class, () -> AuditTenant.open(null));
  }
}
