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
package eu.jsentinel.jcustos.dx.diagnostics;

import eu.jsentinel.jcustos.accountlifecycle.EmailVerificationService;
import eu.jsentinel.jcustos.audit.AuditEventStore;
import eu.jsentinel.jcustos.authentication.ApiKeyStore;
import eu.jsentinel.jcustos.authentication.RefreshTokenStore;
import eu.jsentinel.jcustos.authentication.RememberMeTokenStore;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialStore;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bootstrap.BootstrapStateStore;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptStore;
import eu.jsentinel.jcustos.credential.change.PasswordChangeService;
import eu.jsentinel.jcustos.credential.emergency.MassCredentialStatusChange;
import eu.jsentinel.jcustos.credential.history.PasswordHistoryStore;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialLifecycleService;
import eu.jsentinel.jcustos.credential.reset.PasswordResetService;
import eu.jsentinel.jcustos.credential.reset.ResetTokenRecord;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStatus;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStore;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.CredentialStore;
import eu.jsentinel.jcustos.credential.store.InMemoryCredentialStore;
import eu.jsentinel.jcustos.credential.token.TokenDigestRecord;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialStore;
import eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosStorage;
import eu.jsentinel.jcustos.ratelimiting.RateLimitStore;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import eu.jsentinel.jcustos.session.SessionStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.RecordComponent;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC181 (CWE-1059, CWE-668, decision SC181-D1): the tenancy the documentation promises is the
 * tenancy of the signatures. Until 00.87.00 {@code README.md} said that every Phase-2 store key
 * and Phase-4/7 service is tenant-scoped, while the credential layer is keyed by user name only;
 * two tenants that share a {@code CredentialStore} or a {@code ResetTokenStore} share the
 * credential and the reset links of every user name they both use.
 *
 * <p>The two lists are checked against the real types, so a type sorted into the wrong list
 * fails the test, and the documentation is checked against the lists.</p>
 */
@DisplayName("SC181 - the tenancy of the documentation is the tenancy of the signatures")
class TenantScopeDocumentationTest {

  /** Types whose keys carry the tenant. */
  private static final List<Class<?>> TENANT_SCOPED = List.of(AuditEventStore.class,
      SessionStore.class, LoginAttemptStore.class, RoleAssignmentStore.class,
      BootstrapStateStore.class, RememberMeTokenStore.class, ApiKeyStore.class,
      RefreshTokenStore.class, RateLimitStore.class, JCustosVersionStore.class,
      SingleUseTokenStore.class, TotpCredentialStore.class, WebAuthnCredentialStore.class,
      SecurityKeyAccountStateStore.class, EmailVerificationService.class);

  /** The credential layer: keyed by user name, one tenant per instance. */
  private static final List<Class<?>> SINGLE_TENANT_PER_INSTANCE = List.of(CredentialStore.class,
      PasswordHistoryStore.class, ResetTokenStore.class, PasswordResetService.class,
      PasswordChangeService.class, CredentialLifecycleService.class,
      MassCredentialStatusChange.class);

  private static final String PHRASE = "one tenant per instance";
  private static final String OLD_PROMISE =
      "Every Phase-2 store key and Phase-4/7 service is tenant-scoped.";

  private static boolean carriesTenant(Class<?> type) {
    if (TenantId.class.equals(type)) {
      return true;
    }
    return type.isRecord() && Arrays.stream(type.getRecordComponents())
        .map(RecordComponent::getType).anyMatch(TenantId.class::equals);
  }

  private static List<Method> publicMethods(Class<?> type) {
    return Arrays.stream(type.getDeclaredMethods())
        .filter(m -> Modifier.isPublic(m.getModifiers()) && !m.isSynthetic())
        .toList();
  }

  private static boolean takesTenant(Method method) {
    return Arrays.stream(method.getParameterTypes()).anyMatch(
        TenantScopeDocumentationTest::carriesTenant);
  }

  private static String read(Path file) throws IOException {
    return Files.readString(file, StandardCharsets.UTF_8);
  }

  @Test
  @DisplayName("every tenant-scoped type takes the tenant, directly or in its key")
  void tenantScopedTypesTakeTheTenant() {
    List<String> without = new ArrayList<>();
    for (Class<?> type : TENANT_SCOPED) {
      boolean tenantInSignatures = publicMethods(type).stream().anyMatch(
          TenantScopeDocumentationTest::takesTenant)
          || Arrays.stream(type.getConstructors()).anyMatch(c -> Arrays.stream(
              c.getParameterTypes()).anyMatch(TenantId.class::equals));
      if (!tenantInSignatures) {
        without.add(type.getName());
      }
    }
    assertEquals(List.of(), without);
  }

  @Test
  @DisplayName("every type of the credential layer is addressed by user name and takes no tenant")
  void credentialLayerTakesNoTenant() {
    for (Class<?> type : SINGLE_TENANT_PER_INSTANCE) {
      List<Method> methods = publicMethods(type);
      assertTrue(methods.stream().anyMatch(m -> Arrays.stream(m.getParameterTypes())
              .anyMatch(p -> String.class.equals(p) || Iterable.class.equals(p)
                  || p.isRecord() && Arrays.stream(p.getRecordComponents())
                  .anyMatch(c -> String.class.equals(c.getType())))),
          type.getName() + " is addressed by user name");
      assertFalse(methods.stream().anyMatch(TenantScopeDocumentationTest::takesTenant),
          type.getName() + " takes a tenant now: move it to the tenant-scoped list and update"
              + " README.md, FEATURES.md and its Javadoc");
    }
  }

  @Test
  @DisplayName("README.md drops the blanket promise and names the whole credential layer next to the phrase")
  void readmeNamesTheCredentialLayer() throws IOException {
    String readme = read(RepositoryRoot.find().resolve("README.md"));
    assertFalse(readme.contains(OLD_PROMISE));
    String line = readme.lines().filter(l -> l.contains(PHRASE)
            && l.startsWith("| `TenantId`"))
        .findFirst().orElseThrow(() -> new AssertionError("README.md: the TenantId row names "
            + PHRASE));
    for (Class<?> type : SINGLE_TENANT_PER_INSTANCE) {
      assertTrue(line.contains("`" + type.getSimpleName() + "`")
          || line.contains("credential.reset." + type.getSimpleName()), type.getSimpleName());
    }
    assertTrue(readme.lines().anyMatch(l -> l.startsWith("| `PasswordResetTokenRecord`, "
        + "`PasswordResetService`") && l.contains("The successor knows no tenant")),
        "the deprecation note of accountlifecycle.PasswordResetService names the missing tenant");
    String features = read(RepositoryRoot.find().resolve("FEATURES.md"));
    assertTrue(features.lines().anyMatch(l -> l.startsWith("| `CredentialStore` ")
        && l.contains("ein Mandant je Instanz")), "FEATURES.md: CredentialStore row");
  }

  @Test
  @DisplayName("the Javadoc of the credential stores and of the reset service says one tenant per instance")
  void javadocSaysOneTenantPerInstance() throws IOException {
    Path sources = RepositoryRoot.find().resolve("jCustos-core/src/main/java");
    for (Class<?> type : List.of(CredentialStore.class, PasswordHistoryStore.class,
        ResetTokenStore.class, PasswordResetService.class)) {
      String source = read(sources.resolve(type.getName().replace('.', '/') + ".java"));
      String typeDoc = source.substring(0, source.indexOf("public " + (type.isInterface()
          ? "interface " : "final class ") + type.getSimpleName()));
      assertTrue(typeDoc.replaceAll("\\s*\\*\\s*", " ").contains(PHRASE), type.getName());
    }
    String deprecated = read(sources.resolve(
        "eu/jsentinel/jcustos/accountlifecycle/PasswordResetService.java"));
    String note = deprecated.substring(deprecated.indexOf("@deprecated"),
        deprecated.indexOf("@Deprecated(")).replaceAll("\\s*\\*\\s*", " ");
    assertTrue(note.contains("The successor knows no tenant"), note);
  }

  @Test
  @DisplayName("a credential store keeps one record per user name: a second tenant's alice is refused")
  void oneRecordPerUserName() {
    InMemoryCredentialStore store = new InMemoryCredentialStore();
    Instant now = Instant.parse("2026-12-29T10:00:00Z");
    store.register(new CredentialRecord("alice", "hash-a", CredentialStatus.ACTIVE, 1L, now, now));

    assertThrows(IllegalStateException.class, () -> store.register(
        new CredentialRecord("alice", "hash-b", CredentialStatus.ACTIVE, 1L, now, now)));
  }

  @Test
  @DisplayName("two resetTokenStore() adapters of one Eclipse Store storage see the same links")
  void resetTokenStoresOfOneStorageShareTheTable(@TempDir Path directory) {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(directory)) {
      ResetTokenStore first = storage.resetTokenStore();
      ResetTokenStore second = storage.resetTokenStore();
      Instant now = Instant.now();
      first.save(new ResetTokenRecord(new TokenDigestRecord("selector-sc181", new byte[] {7, 8, 9}),
          "alice", now, now.plus(Duration.ofHours(1)), ResetTokenStatus.ISSUED, 1L));

      assertEquals(List.of("selector-sc181"), second.findByUsername("alice").stream()
          .map(link -> link.digest().selector()).toList());
    }
  }
}
