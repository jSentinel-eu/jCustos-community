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
package eu.jsentinel.jcustos.authentication.assurance;

import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.InMemorySubjectStore;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.EnumSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The value types of the step-up and the assurance hook (00.86.00, S5a): {@link StepUpCheck},
 * {@link AvailableProofMethods#accepted()} and {@link AuthenticationAssuranceLookups}.
 */
@DisplayName("S5a — StepUpCheck, AvailableProofMethods, AuthenticationAssuranceLookups")
class StepUpCheckTest {

  private static final Instant T0 = Instant.parse("2026-12-13T10:00:00Z");
  private static final AuthenticationAssurance ASSURANCE = AuthenticationAssurance.first(
      SessionId.of("sref-0123456789abcdef"), TenantId.DEFAULT, SubjectId.of("alice"),
      AuthenticationProof.password(T0), T0);

  private static final JCustosSubject ALICE =
      new JCustosSubject("alice", "Alice", Set.of(), Set.of());
  private static final JCustosSubject MALLORY =
      new JCustosSubject("mallory", "Mallory", Set.of(), Set.of());

  private static AccessContext context(Map<String, Object> attributes) {
    return context(Optional.of(ALICE), attributes);
  }

  private static AccessContext context(Optional<JCustosSubject> subject,
                                       Map<String, Object> attributes) {
    return new AccessContext(subject, "vaadin-view", "Admin", "navigate", attributes);
  }

  /** The application user bound in the subject store; its id is its name. */
  record User(String name, String tenant) {
  }

  @AfterEach
  void reset() {
    AuthenticationAssuranceLookups.reset();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("Required copies available and refuses a method the requirement does not accept")
  void required() {
    StepUpRequirement requirement = StepUpRequirement.securityKey(Duration.ofMinutes(5));
    Set<ProofMethod> source = EnumSet.of(ProofMethod.SECURITY_KEY);
    StepUpCheck.Required required = new StepUpCheck.Required(requirement, source);
    source.clear();
    assertEquals(Set.of(ProofMethod.SECURITY_KEY), required.available());
    assertTrue(required.satisfiable());
    assertThrows(UnsupportedOperationException.class,
        () -> required.available().add(ProofMethod.TOTP));
    assertThrows(IllegalArgumentException.class,
        () -> new StepUpCheck.Required(requirement, Set.of(ProofMethod.TOTP)));
    StepUpCheck.Required none = new StepUpCheck.Required(requirement, Set.of());
    assertFalse(none.satisfiable());
    assertThrows(NullPointerException.class, () -> new StepUpCheck.Required(null, Set.of()));
    assertThrows(NullPointerException.class, () -> new StepUpCheck.Required(requirement, null));
    assertThrows(NullPointerException.class, () -> new StepUpCheck.Satisfied(null));
  }

  @Test
  @DisplayName("the default availability offers every factor but the enrolment link")
  void acceptedAvailability() {
    assertEquals(EnumSet.complementOf(EnumSet.of(ProofMethod.ENROLMENT_LINK)),
        AvailableProofMethods.accepted().availableFor(TenantId.DEFAULT, SubjectId.of("alice")));
  }

  @Test
  @DisplayName("lookups: empty without a lookup, the handed-over assurance first, then the lookup")
  void lookups() {
    assertEquals(Optional.empty(), AuthenticationAssuranceLookups.current());
    assertEquals(Optional.empty(), AuthenticationAssuranceLookups.find(context(Map.of())));

    AuthenticationAssuranceLookup lookup = ignored -> Optional.of(ASSURANCE);
    AuthenticationAssuranceLookups.use(lookup);
    assertSame(lookup, AuthenticationAssuranceLookups.current().orElseThrow());
    assertEquals(Optional.of(ASSURANCE), AuthenticationAssuranceLookups.find(context(Map.of())));

    AuthenticationAssurance handedOver = ASSURANCE.withWithheldRoles(Set.of(), T0);
    assertEquals(Optional.of(handedOver), AuthenticationAssuranceLookups.find(
        context(Map.of(AuthenticationAssuranceLookups.ATTRIBUTE_KEY, handedOver))));
    assertEquals(Optional.of(ASSURANCE), AuthenticationAssuranceLookups.find(
        context(Map.of(AuthenticationAssuranceLookups.ATTRIBUTE_KEY, "not an assurance"))),
        "a value of another type in the attribute is ignored");

    AuthenticationAssuranceLookups.reset();
    assertEquals(Optional.empty(), AuthenticationAssuranceLookups.find(context(Map.of())));
  }

  @Test
  @DisplayName("CWE-384: an assurance of another subject - handed over or looked up - is empty")
  void otherSubject() {
    Map<String, Object> planted = Map.of(AuthenticationAssuranceLookups.ATTRIBUTE_KEY, ASSURANCE);
    assertEquals(Optional.empty(),
        AuthenticationAssuranceLookups.find(context(Optional.of(MALLORY), planted)),
        "alice's proofs never count for mallory");
    assertEquals(Optional.empty(),
        AuthenticationAssuranceLookups.find(context(Optional.empty(), planted)),
        "nor for a request without a subject");

    AuthenticationAssuranceLookups.use(ignored -> Optional.of(ASSURANCE));
    assertEquals(Optional.empty(),
        AuthenticationAssuranceLookups.find(context(Optional.of(MALLORY), Map.of())),
        "a lookup that breaks its contract is caught as well");
    assertEquals(Optional.of(ASSURANCE),
        AuthenticationAssuranceLookups.find(context(Optional.of(ALICE), Map.of())));
  }

  @Test
  @DisplayName("CWE-384: with the subject bound, the assurance must be of the subject's tenant")
  void otherTenant() {
    InMemorySubjectStore store = new InMemorySubjectStore();
    SubjectStores.setSubjectStore(store);
    JCustosServiceResolver.setAuthenticationService(new AuthenticationService<String, User>() {
      @Override
      public boolean checkCredentials(String credentials) {
        return false;
      }

      @Override
      public User loadSubject(String credentials) {
        return null;
      }

      @Override
      public Class<User> subjectType() {
        return User.class;
      }
    });
    JCustosServiceResolver.<User>setSubjectIdResolver(new SubjectIdResolver<>() {
      @Override
      public SubjectId resolve(User user) {
        return SubjectId.of(user.name());
      }

      @Override
      public TenantId tenantFor(User user) {
        if (user.tenant() == null) {
          throw new IllegalStateException("tenant directory down");
        }
        return TenantId.of(user.tenant());
      }
    });
    AuthenticationAssurance acme = AuthenticationAssurance.first(
        SessionId.of("sref-0123456789abcdef"), TenantId.of("acme"), SubjectId.of("alice"),
        AuthenticationProof.password(T0), T0);
    Map<String, Object> handedOver = Map.of(AuthenticationAssuranceLookups.ATTRIBUTE_KEY, acme);

    store.setCurrentSubject(new User("alice", "acme"), User.class);
    assertEquals(Optional.of(acme), AuthenticationAssuranceLookups.find(context(handedOver)));

    store.setCurrentSubject(new User("alice", "globex"), User.class);
    assertEquals(Optional.empty(), AuthenticationAssuranceLookups.find(context(handedOver)),
        "the same subject id in another tenant is another subject");

    store.setCurrentSubject(new User("alice", null), User.class);
    assertEquals(Optional.empty(), AuthenticationAssuranceLookups.find(context(handedOver)),
        "a tenant that cannot be established reads as empty (fail closed)");
  }

  @Test
  @DisplayName("a failing or null-answering lookup reads as no assurance (fail closed)")
  void failingLookup() {
    AuthenticationAssuranceLookups.use(ignored -> {
      throw new IllegalStateException("session store down");
    });
    assertEquals(Optional.empty(), AuthenticationAssuranceLookups.find(context(Map.of())));
    AuthenticationAssuranceLookups.use(ignored -> null);
    assertEquals(Optional.empty(), AuthenticationAssuranceLookups.find(context(Map.of())));
    assertThrows(NullPointerException.class, () -> AuthenticationAssuranceLookups.use(null));
    assertThrows(NullPointerException.class, () -> AuthenticationAssuranceLookups.find(null));
  }
}
