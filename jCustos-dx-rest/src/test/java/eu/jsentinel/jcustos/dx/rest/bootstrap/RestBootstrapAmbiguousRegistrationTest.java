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
package eu.jsentinel.jcustos.dx.rest.bootstrap;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authentication.PasswordHasher;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.roles.RoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.RehashDecision;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.logout.LogoutListener;
import eu.jsentinel.jcustos.logout.LogoutScope;
import eu.jsentinel.jcustos.logout.LogoutService;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.net.ClientAddressResolver;
import eu.jsentinel.jcustos.net.ClientRequestView;
import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.policy.api.PolicyContext;
import eu.jsentinel.jcustos.policy.api.PolicyDecision;
import eu.jsentinel.jcustos.policy.api.ResourceRef;
import eu.jsentinel.jcustos.policy.api.SubjectPredicates;
import eu.jsentinel.jcustos.policy.impl.InMemoryPolicyRegistry;
import eu.jsentinel.jcustos.policy.spi.PolicyRegistry;
import eu.jsentinel.jcustos.policy.spi.ResourceResolver;
import eu.jsentinel.jcustos.policy.spi.ResourceResolverRegistry;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import eu.jsentinel.jcustos.session.SessionContext;
import eu.jsentinel.jcustos.session.SessionDecision;
import eu.jsentinel.jcustos.session.SessionPolicy;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

import java.io.IOException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER32 (CWE-703, CWE-755, CWE-778, CWE-613): an optional service registered more than once
 * through {@code META-INF/services} refuses the start in every mode with
 * {@link JCustosBootstrapException} and the ERROR {@code ambiguous-<concern>} (ER32-D1,
 * option c). Until 00.87.00 several of these registrations - the audit service, the
 * login-attempt policy, the logout service, and depending on the configuration the policy
 * registry, the role hierarchy and the subject id resolver - already failed {@code install()}
 * in every mode, with the raw {@link IllegalStateException}; the others let the application
 * start with a service that throws on every use. The registrations are real: a
 * {@code META-INF/services} directory on a context class loader, read by the same
 * {@code ServiceLoader} lookup the resolver uses at run time.
 */
@DisplayName("ER32: ambiguous SPI registrations of optional services refuse the start in every mode")
class RestBootstrapAmbiguousRegistrationTest {

  @TempDir
  Path services;

  @BeforeEach
  @AfterEach
  void resetResolver() {
    JCustosServiceResolver.resetAll();
  }

  static Stream<Arguments> ambiguousServices() {
    return Stream.of(
        Arguments.of(JCustosAuditService.class, AuditA.class, AuditB.class,
            "ambiguous-audit-service"),
        Arguments.of(LoginAttemptPolicy.class, LoginA.class, LoginB.class,
            "ambiguous-login-attempt-policy"),
        Arguments.of(SessionPolicy.class, SessionA.class, SessionB.class,
            "ambiguous-session-policy"),
        Arguments.of(PasswordHasher.class, HasherA.class, HasherB.class,
            "ambiguous-password-hasher"),
        Arguments.of(PasswordHashingService.class, HashingA.class, HashingB.class,
            "ambiguous-credential-hashing-service"),
        Arguments.of(ClientAddressResolver.class, AddressA.class, AddressB.class,
            "ambiguous-client-address-resolver"),
        Arguments.of(RoleHierarchy.class, HierarchyA.class, HierarchyB.class,
            "ambiguous-role-hierarchy"),
        Arguments.of(PolicyRegistry.class, PoliciesA.class, PoliciesB.class,
            "ambiguous-policy-registry"),
        Arguments.of(ResourceResolverRegistry.class, ResourcesA.class, ResourcesB.class,
            "ambiguous-resource-resolver-registry"),
        Arguments.of(LogoutService.class, LogoutA.class, LogoutB.class,
            "ambiguous-logout-service"),
        Arguments.of(SubjectIdResolver.class, SubjectIdsA.class, SubjectIdsB.class,
            "ambiguous-subject-id-resolver"),
        Arguments.of(JCustosVersionStore.class, VersionsA.class, VersionsB.class,
            "ambiguous-version-store"));
  }

  /** Every concern in every non-STRICT mode. */
  static Stream<Arguments> ambiguousServicesInLenientModes() {
    return ambiguousServices().flatMap(concern -> Stream.of(JCustosBootstrapMode.values())
        .filter(mode -> mode != JCustosBootstrapMode.STRICT)
        .map(mode -> {
          Object[] values = concern.get();
          return Arguments.of(values[0], values[1], values[2], values[3], mode);
        }));
  }

  @ParameterizedTest(name = "{3} in {4}")
  @MethodSource("ambiguousServicesInLenientModes")
  @DisplayName("two registrations refuse the start outside STRICT as well, naming both")
  void severalRegistrations_refuseLenientStart(Class<?> spi, Class<?> first, Class<?> second,
                                               String code, JCustosBootstrapMode mode)
      throws IOException {
    register(spi, first, second);

    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> withRegistrations(() -> RestSecurity.bootstrap().mode(mode).install()));

    JCustosBootstrapWarning finding = finding(refused.warnings(), code);
    assertEquals(Severity.ERROR, finding.severity());
    assertTrue(finding.message().contains(first.getName())
            && finding.message().contains(second.getName()),
        "the finding names the registrations: " + finding.message());
  }

  @ParameterizedTest(name = "{3}")
  @MethodSource("ambiguousServices")
  @DisplayName("STRICT refuses to start with the ambiguous-<concern> finding, not a raw exception")
  void severalRegistrations_refuseStrictStart(Class<?> spi, Class<?> first, Class<?> second,
                                              String code) throws IOException {
    register(spi, first, second);

    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> withRegistrations(() -> strictBootstrap().install()));

    assertEquals(Severity.ERROR, finding(refused.warnings(), code).severity());
  }

  @Test
  @DisplayName("an explicitly configured service wins over the registrations and is not reported")
  void explicitService_isNotReported() throws IOException {
    register(JCustosAuditService.class, AuditA.class, AuditB.class);

    JCustosRuntime runtime = withRegistrations(() -> RestSecurity.bootstrap()
        .mode(JCustosBootstrapMode.DEVELOPMENT)
        .audit(a -> a.logging())
        .install());

    assertTrue(runtime.warnings().stream()
            .noneMatch(w -> w.code().startsWith("ambiguous-")),
        runtime.warnings().toString());
  }

  @Test
  @DisplayName("an explicit registry wins: .policies(p -> p.registry(...)) is not reported")
  void explicitRegistry_isNotReported() throws IOException {
    register(PolicyRegistry.class, PoliciesA.class, PoliciesB.class);
    InMemoryPolicyRegistry explicit = new InMemoryPolicyRegistry();

    JCustosRuntime runtime = withRegistrations(() -> RestSecurity.bootstrap()
        .mode(JCustosBootstrapMode.DEVELOPMENT)
        .policies(p -> p.registry(explicit).register(viewerPolicy()))
        .install());

    assertTrue(runtime.warnings().stream()
            .noneMatch(w -> w.code().startsWith("ambiguous-")),
        runtime.warnings().toString());
    assertTrue(explicit.find("docs.viewer").isPresent(), "the policy lands in the explicit one");
  }

  // ── conditional paths of the configuration pass that used to throw the raw exception ──

  @ParameterizedTest(name = "{0}")
  @EnumSource(JCustosBootstrapMode.class)
  @DisplayName(".policies(p -> p.register(...)) with two registries refuses the start")
  void configuredPolicies_withAmbiguousRegistry_refuseTheStart(JCustosBootstrapMode mode)
      throws IOException {
    register(PolicyRegistry.class, PoliciesA.class, PoliciesB.class);

    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> withRegistrations(() -> RestSecurity.bootstrap()
            .mode(mode)
            .policies(p -> p.register(viewerPolicy()))
            .install()));

    assertEquals(Severity.ERROR,
        finding(refused.warnings(), "ambiguous-policy-registry").severity());
  }

  @ParameterizedTest(name = "{0}")
  @EnumSource(JCustosBootstrapMode.class)
  @DisplayName(".sessions(s -> s.securityVersion(...)) with two subject id resolvers refuses")
  void securityVersion_withAmbiguousSubjectIds_refusesTheStart(JCustosBootstrapMode mode)
      throws IOException {
    register(SubjectIdResolver.class, SubjectIdsA.class, SubjectIdsB.class);

    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> withRegistrations(() -> RestSecurity.bootstrap()
            .mode(mode)
            .sessions(s -> s.securityVersion(new InMemoryJCustosVersionStore()))
            .install()));

    assertEquals(Severity.ERROR,
        finding(refused.warnings(), "ambiguous-subject-id-resolver").severity());
  }

  @ParameterizedTest(name = "{0}")
  @EnumSource(JCustosBootstrapMode.class)
  @DisplayName("a composed session policy with two audit services refuses the start")
  void sessionTimeout_withAmbiguousAudit_refusesTheStart(JCustosBootstrapMode mode)
      throws IOException {
    register(JCustosAuditService.class, AuditA.class, AuditB.class);

    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> withRegistrations(() -> RestSecurity.bootstrap()
            .mode(mode)
            .sessions(s -> s.timeout(Duration.ofMinutes(10)))
            .install()));

    assertEquals(Severity.ERROR,
        finding(refused.warnings(), "ambiguous-audit-service").severity());
  }

  @ParameterizedTest(name = "{0}")
  @EnumSource(JCustosBootstrapMode.class)
  @DisplayName(".audit(a -> a.credentialEvents(false)) with two audit services refuses")
  void credentialEventsOnly_withAmbiguousAudit_refusesTheStart(JCustosBootstrapMode mode)
      throws IOException {
    register(JCustosAuditService.class, AuditA.class, AuditB.class);

    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> withRegistrations(() -> RestSecurity.bootstrap()
            .mode(mode)
            .audit(a -> a.credentialEvents(false))
            .install()));

    assertEquals(Severity.ERROR,
        finding(refused.warnings(), "ambiguous-audit-service").severity());
    assertFalse(JCustosServiceResolver.findCredentialAuditPublisher().isPresent(),
        "the refused start leaves no credential publisher behind");
  }

  // ── helpers ──────────────────────────────────────────────────────

  /** STRICT with everything else configured, so only the ambiguity can refuse the start. */
  private static RestJCustosBootstrap strictBootstrap() {
    return RestSecurity.bootstrap()
        .mode(JCustosBootstrapMode.STRICT)
        .denyByDefault(true)
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .subjectResolver(new NoSubject());
  }

  /** Writes the {@code META-INF/services} file of {@code spi} into the temporary directory. */
  private void register(Class<?> spi, Class<?>... providers) throws IOException {
    Path dir = Files.createDirectories(services.resolve("META-INF/services"));
    StringBuilder lines = new StringBuilder();
    for (Class<?> provider : providers) {
      lines.append(provider.getName()).append('\n');
    }
    Files.writeString(dir.resolve(spi.getName()), lines);
  }

  /** Runs {@code action} with the temporary directory on the thread's context class loader. */
  private <T> T withRegistrations(Supplier<T> action) {
    Thread thread = Thread.currentThread();
    ClassLoader previous = thread.getContextClassLoader();
    try (URLClassLoader loader = new URLClassLoader(new URL[] {services.toUri().toURL()},
        RestBootstrapAmbiguousRegistrationTest.class.getClassLoader())) {
      thread.setContextClassLoader(loader);
      return action.get();
    } catch (IOException e) {
      throw new AssertionError(e);
    } finally {
      thread.setContextClassLoader(previous);
    }
  }

  private static Policy viewerPolicy() {
    return Policy.named("docs.viewer")
        .allowIf(SubjectPredicates.hasRole("ROLE_USER"))
        .deny("not a viewer")
        .build();
  }

  private static JCustosBootstrapWarning finding(List<JCustosBootstrapWarning> warnings,
                                                 String code) {
    return warnings.stream().filter(w -> code.equals(w.code())).findFirst()
        .orElseThrow(() -> new AssertionError(code + " not reported: " + warnings));
  }

  private static final class NoSubject implements RestSubjectResolver {
    @Override
    public Optional<JCustosSubject> resolveSubject(RestRequest request) {
      return Optional.empty();
    }
  }

  // ── providers, loaded by ServiceLoader through their public no-argument constructor ──

  /** An audit service; never called, the bootstrap only has to see two of them. */
  public static class AuditA implements JCustosAuditService {
    @Override
    public void publish(AuditEvent event) {
      // discarded
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.of();
    }
  }

  /** A second registration of the audit SPI. */
  public static final class AuditB extends AuditA {
  }

  /** A login-attempt policy that never throttles. */
  public static class LoginA implements LoginAttemptPolicy {
    @Override
    public LoginAttemptDecision beforeAttempt(LoginAttemptContext context) {
      throw new UnsupportedOperationException("not used by the bootstrap");
    }

    @Override
    public void recordSuccess(LoginAttemptContext context) {
      // nothing to count
    }

    @Override
    public void recordFailure(LoginAttemptContext context) {
      // nothing to count
    }
  }

  /** A second registration of the login-attempt SPI. */
  public static final class LoginB extends LoginA {
  }

  /** A session policy. */
  public static class SessionA implements SessionPolicy<Object> {
    @Override
    public SessionDecision beforeNavigation(SessionContext<Object> context) {
      throw new UnsupportedOperationException("not used by the bootstrap");
    }
  }

  /** A second registration of the session SPI. */
  public static final class SessionB extends SessionA {
  }

  /** A password hasher. */
  public static class HasherA implements PasswordHasher {
    @Override
    public String hash(char[] rawPassword) {
      throw new UnsupportedOperationException("not used by the bootstrap");
    }

    @Override
    public boolean verify(char[] rawPassword, String storedHash) {
      return false;
    }
  }

  /** A second registration of the hasher SPI. */
  public static final class HasherB extends HasherA {
  }

  /** A client address resolver. */
  public static class AddressA implements ClientAddressResolver {
    @Override
    public Optional<String> resolve(ClientRequestView request) {
      return Optional.empty();
    }
  }

  /** A second registration of the client address SPI. */
  public static final class AddressB extends AddressA {
  }

  /** A role hierarchy without inheritance. */
  public static class HierarchyA implements RoleHierarchy {
    @Override
    public Set<RoleName> impliedRoles(RoleName held) {
      return Set.of(held);
    }
  }

  /** A second registration of the role hierarchy SPI. */
  public static final class HierarchyB extends HierarchyA {
  }

  /** A policy registry that knows no policy. */
  public static class PoliciesA implements PolicyRegistry {
    @Override
    public void register(Policy policy) {
      // forgotten
    }

    @Override
    public Optional<Policy> find(String name) {
      return Optional.empty();
    }

    @Override
    public PolicyDecision evaluate(String name, PolicyContext context) {
      return PolicyDecision.denied("unknown policy");
    }
  }

  /** A second registration of the policy registry SPI. */
  public static final class PoliciesB extends PoliciesA {
  }

  /** A logout service. */
  public static class LogoutA implements LogoutService {
    @Override
    public void logout(SubjectId subjectId, LogoutScope scope) {
      // nothing to end
    }

    @Override
    public void addListener(LogoutListener listener) {
      // not kept
    }

    @Override
    public void removeListener(LogoutListener listener) {
      // not kept
    }
  }

  /** A second registration of the logout SPI. */
  public static final class LogoutB extends LogoutA {
  }

  /** A subject id resolver. */
  public static class SubjectIdsA implements SubjectIdResolver<Object> {
    @Override
    public SubjectId resolve(Object subject) {
      throw new UnsupportedOperationException("not used by the bootstrap");
    }
  }

  /** A second registration of the subject id SPI. */
  public static final class SubjectIdsB extends SubjectIdsA {
  }

  /** A credential hashing pipeline; never called, the bootstrap only has to see two of them. */
  public static class HashingA implements PasswordHashingService {
    @Override
    public PasswordHashResult hash(char[] password) {
      throw new UnsupportedOperationException("not used by the bootstrap");
    }

    @Override
    public CredentialVerificationResult verify(char[] password, String encodedHash) {
      throw new UnsupportedOperationException("not used by the bootstrap");
    }

    @Override
    public RehashDecision needsRehash(String encodedHash) {
      throw new UnsupportedOperationException("not used by the bootstrap");
    }

    @Override
    public CredentialVerificationResult verifyAgainstNothing(char[] password) {
      throw new UnsupportedOperationException("not used by the bootstrap");
    }
  }

  /** A second registration of the credential hashing SPI. */
  public static final class HashingB extends HashingA {
  }

  /** A resource resolver registry that knows no resolver. */
  public static class ResourcesA implements ResourceResolverRegistry {
    @Override
    public void register(ResourceResolver<?> resolver) {
      // forgotten
    }

    @Override
    public Optional<ResourceResolver<?>> find(String resourceType) {
      return Optional.empty();
    }

    @Override
    public Optional<Map<String, Object>> resolveAttributes(ResourceRef ref) {
      return Optional.empty();
    }
  }

  /** A second registration of the resource resolver registry SPI. */
  public static final class ResourcesB extends ResourcesA {
  }

  /** A version store; never called, the bootstrap only has to see two of them. */
  public static class VersionsA implements JCustosVersionStore {
    @Override
    public JCustosVersion current(JCustosVersionKey key) {
      throw new UnsupportedOperationException("not used by the bootstrap");
    }

    @Override
    public JCustosVersion increment(JCustosVersionKey key) {
      throw new UnsupportedOperationException("not used by the bootstrap");
    }

    @Override
    public void reset(JCustosVersionKey key) {
      // nothing stored
    }
  }

  /** A second registration of the version store SPI. */
  public static final class VersionsB extends VersionsA {
  }
}
