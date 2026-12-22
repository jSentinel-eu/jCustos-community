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
package eu.jsentinel.jcustos.dx.vaadin.bootstrap;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.components.SecuredVisibility.Requirement;
import eu.jsentinel.jcustos.dx.vaadin.routes.SessionManagementContext;
import eu.jsentinel.jcustos.dx.vaadin.routes.VaadinRouteContext;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER43 (CWE-1108): the Vaadin holders are process-global. A second {@code install()} in the
 * same JVM that would publish a different session store, access requirement or route hint is
 * refused with {@link IllegalStateException} before it changes any process-global state, so
 * the first application keeps its configuration. Until 00.87.00 the second bootstrap replaced
 * the first one's values silently.
 */
@DisplayName("ER43 — a conflicting second Vaadin bootstrap is refused and leaves the first intact")
class VaadinHolderConflictBootstrapTest {

  private static final Requirement ADMIN_SESSIONS =
      Requirement.permission(new PermissionName("admin:sessions"));
  private static final Requirement OTHER_PERMISSION =
      Requirement.permission(new PermissionName("admin:everything"));

  private final InMemorySessionStore firstStore = new InMemorySessionStore();
  private final InMemorySessionStore secondStore = new InMemorySessionStore();

  @BeforeEach
  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
    SessionManagementContext.reset();
    VaadinRouteContext.reset();
    VaadinSessionRevocation.useSessionStore(null);
    SubjectStores.reset();
  }

  private static VaadinJCustosBootstrap base(String loginRoute) {
    return VaadinSecurity.bootstrap()
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .loginRoute(loginRoute);
  }

  private static void installWithView(SessionStore store, Requirement requirement,
                                      String loginRoute) {
    base(loginRoute)
        .sessions(s -> s.storeBacked(store))
        .sessionManagementView(requirement)
        .install();
  }

  @Test
  @DisplayName("two installs with different stores and the view: the second throws, the first store stays")
  void differentStoresWithTheViewAreRefused() {
    installWithView(firstStore, ADMIN_SESSIONS, "first-login");

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> installWithView(secondStore, ADMIN_SESSIONS, "second-login"));

    assertTrue(refused.getMessage().contains("process-global"), refused.getMessage());
    assertSame(firstStore, VaadinSessionRevocation.findSessionStore().orElseThrow(),
        "the revocation check of the first application must keep the first store");
    assertEquals(Optional.of(ADMIN_SESSIONS), SessionManagementContext.requirement());
    assertEquals("first-login", JCustosServiceResolver.loginRouteName(),
        "the refused bootstrap must not change any process-global state");
  }

  @Test
  @DisplayName("two installs with different stores without the view: the second throws, the first store stays")
  void differentStoresWithoutTheViewAreRefused() {
    base("first-login").sessions(s -> s.storeBacked(firstStore)).install();

    assertThrows(IllegalStateException.class,
        () -> base("second-login").sessions(s -> s.storeBacked(secondStore)).install());

    assertSame(firstStore, VaadinSessionRevocation.findSessionStore().orElseThrow());
    assertEquals("first-login", JCustosServiceResolver.loginRouteName());
  }

  @Test
  @DisplayName("the same store with a different access requirement is refused")
  void differentRequirementIsRefused() {
    installWithView(firstStore, ADMIN_SESSIONS, "login");

    assertThrows(IllegalStateException.class,
        () -> installWithView(firstStore, OTHER_PERMISSION, "login"));

    assertEquals(Optional.of(ADMIN_SESSIONS), SessionManagementContext.requirement());
  }

  @Test
  @DisplayName("installing the same configuration twice is idempotent")
  void sameConfigurationTwiceSucceeds() {
    installWithView(firstStore, ADMIN_SESSIONS, "login");

    assertDoesNotThrow(() -> installWithView(firstStore, ADMIN_SESSIONS, "login"));

    assertSame(firstStore, VaadinSessionRevocation.findSessionStore().orElseThrow());
    assertEquals(Optional.of(ADMIN_SESSIONS), SessionManagementContext.requirement());
  }

  @Test
  @DisplayName("after reset() a second install with another store succeeds")
  void resetAllowsAnIntentionalReInit() {
    installWithView(firstStore, ADMIN_SESSIONS, "login");

    SessionManagementContext.reset();
    installWithView(secondStore, OTHER_PERMISSION, "login");

    assertSame(secondStore, VaadinSessionRevocation.findSessionStore().orElseThrow());
    assertEquals(Optional.of(OTHER_PERMISSION), SessionManagementContext.requirement());
  }

  @Test
  @DisplayName("a different store than the one registered by hand is refused")
  void manualRegistrationIsNotReplaced() {
    VaadinSessionRevocation.useSessionStore(firstStore);

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> base("login").sessions(s -> s.storeBacked(secondStore)).install());

    assertTrue(refused.getMessage().contains("VaadinSessionRevocation"), refused.getMessage());

    assertSame(firstStore, VaadinSessionRevocation.findSessionStore().orElseThrow());
  }

  @Test
  @DisplayName("a different route hint is refused before anything is published; equal hints pass")
  void routeHintsAreConflictProtected() {
    base("first-login")
        .afterLoginRoute("home")
        .passwordResetRoute("reset")
        .install();

    assertDoesNotThrow(() -> base("first-login")
        .afterLoginRoute("home")
        .passwordResetRoute("reset")
        .install());
    assertThrows(IllegalStateException.class, () -> base("second-login")
        .afterLoginRoute("dashboard")
        .install());
    assertThrows(IllegalStateException.class, () -> base("second-login")
        .passwordResetRoute("forgot")
        .install());

    assertEquals(Optional.of("home"), VaadinRouteContext.afterLoginRoute());
    assertEquals(Optional.of("reset"), VaadinRouteContext.passwordResetRoute());
    assertEquals("first-login", JCustosServiceResolver.loginRouteName());
  }
}
