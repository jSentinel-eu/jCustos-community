/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.dx.vaadin.routes;

import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.components.SecuredVisibility.Requirement;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;
import eu.jsentinel.jcustos.dx.vaadin.routes.AccessDeniedTestViews.FirstAccessDeniedView;
import eu.jsentinel.jcustos.dx.vaadin.routes.AccessDeniedTestViews.SecondAccessDeniedView;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Optional;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * ER43 (CWE-1108): {@link SessionManagementContext} and {@link VaadinRouteContext} are
 * process-global and refuse a conflicting publication instead of replacing the first one
 * silently - the R06 protection the standalone holders have had since 00.76.10.
 */
@DisplayName("ER43 — the Vaadin route holders refuse a conflicting publication")
class VaadinHolderConflictTest {

  private static final Requirement ADMIN_SESSIONS =
      Requirement.permission(new PermissionName("admin:sessions"));

  private final InMemorySessionStore first = new InMemorySessionStore();
  private final InMemorySessionStore second = new InMemorySessionStore();

  @BeforeEach
  @AfterEach
  void reset() {
    SessionManagementContext.reset();
    VaadinRouteContext.reset();
    VaadinSessionRevocation.useSessionStore(null);
  }

  @Test
  @DisplayName("SessionManagementContext: a different store throws and both holders keep the first")
  void differentStoreIsRefused() {
    SessionManagementContext.publish(first, null, ADMIN_SESSIONS);

    assertThrows(IllegalStateException.class,
        () -> SessionManagementContext.publish(second, null, ADMIN_SESSIONS));

    assertSame(first, SessionManagementContext.store().orElseThrow());
    assertSame(first, VaadinSessionRevocation.findSessionStore().orElseThrow());
  }

  @Test
  @DisplayName("SessionManagementContext: a different revoke handler or requirement throws")
  void differentRevokeOrRequirementIsRefused() {
    Consumer<SessionRecord> handler = record -> { };
    SessionManagementContext.publish(first, handler, ADMIN_SESSIONS);

    assertThrows(IllegalStateException.class,
        () -> SessionManagementContext.publish(first, record -> { }, ADMIN_SESSIONS));
    assertThrows(IllegalStateException.class,
        () -> SessionManagementContext.publish(first, handler, Requirement.none()));

    assertSame(handler, SessionManagementContext.revoke());
    assertEquals(Optional.of(ADMIN_SESSIONS), SessionManagementContext.requirement());
  }

  @Test
  @DisplayName("SessionManagementContext: the same values again are idempotent; reset() allows a re-init")
  void sameValuesAndResetPass() {
    SessionManagementContext.publish(first, null, ADMIN_SESSIONS);

    assertDoesNotThrow(() -> SessionManagementContext.publish(first, null,
        Requirement.permission(new PermissionName("admin:sessions"))));

    SessionManagementContext.reset();
    SessionManagementContext.publish(second, null, null);
    assertSame(second, SessionManagementContext.store().orElseThrow());
  }

  @Test
  @DisplayName("SessionManagementContext: a store registered with VaadinSessionRevocation by hand is not replaced")
  void revocationStoreIsNotReplaced() {
    VaadinSessionRevocation.useSessionStore(first);

    assertThrows(IllegalStateException.class,
        () -> SessionManagementContext.publish(second, null, ADMIN_SESSIONS));

    assertEquals(Optional.empty(), SessionManagementContext.store(),
        "a refused publication changes nothing");
    assertSame(first, VaadinSessionRevocation.findSessionStore().orElseThrow());
  }

  @Test
  @DisplayName("VaadinRouteContext: a different value throws and keeps the first; an equal value passes")
  void routeHintsRefuseADifferentValue() {
    VaadinRouteContext.publishErrorView(FirstAccessDeniedView.class);
    VaadinRouteContext.publishAfterLoginRoute("home");
    VaadinRouteContext.publishPasswordResetRoute("reset");

    assertDoesNotThrow(() -> {
      VaadinRouteContext.publishErrorView(FirstAccessDeniedView.class);
      VaadinRouteContext.publishAfterLoginRoute("home");
      VaadinRouteContext.publishPasswordResetRoute("reset");
      VaadinRouteContext.requireCompatible(FirstAccessDeniedView.class, "home", "reset");
      VaadinRouteContext.requireCompatible(null, null, null);
    });
    assertThrows(IllegalStateException.class, () -> VaadinRouteContext.publishErrorView(SecondAccessDeniedView.class));
    assertThrows(IllegalStateException.class,
        () -> VaadinRouteContext.publishAfterLoginRoute("dashboard"));
    assertThrows(IllegalStateException.class,
        () -> VaadinRouteContext.publishPasswordResetRoute("forgot"));
    assertThrows(IllegalStateException.class,
        () -> VaadinRouteContext.requireCompatible(null, "dashboard", null));

    assertEquals(Optional.of(FirstAccessDeniedView.class), VaadinRouteContext.errorView());
    assertEquals(Optional.of("home"), VaadinRouteContext.afterLoginRoute());
    assertEquals(Optional.of("reset"), VaadinRouteContext.passwordResetRoute());

    VaadinRouteContext.reset();
    VaadinRouteContext.publishAfterLoginRoute("dashboard");
    assertEquals(Optional.of("dashboard"), VaadinRouteContext.afterLoginRoute());
  }
}
