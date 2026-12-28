package eu.jsentinel.jcustos.demo.skill.standalone.security.bootstrap;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.demo.skill.standalone.security.services.SubjectIdResolverImpl;
import eu.jsentinel.jcustos.dx.bootstrap.SessionBootstrap;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.ServiceLoader;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL087 (CWE-636): the hardening layer refuses to start without the registrations it exists for,
 * instead of running as if it were applied. Until 00.86.00 {@code contributeSessions} skipped a
 * missing {@link JCustosVersionStore} or {@link SubjectIdResolver} without a word, so a project
 * rendered from an incomplete template set kept every session alive across role changes,
 * password changes and deletions.
 *
 * <p>No mocks: the real store and the demo's real resolver; the {@link SessionBootstrap} is a
 * JDK dynamic proxy that records the calls.
 */
class HardeningRegistrationTest {

  @Test
  void aMissingVersionStoreStopsTheStart() {
    List<String> calls = new ArrayList<>();
    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> HardeningBootstrapExtension.bindSessions(recording(calls), Optional.empty(),
            Optional.of(resolver())));
    assertEquals(HardeningBootstrapExtension.MISSING_VERSION_STORE, refused.getMessage());
    assertTrue(calls.isEmpty(), "nothing is bound when the start is refused: " + calls);
  }

  @Test
  void aMissingSubjectIdResolverStopsTheStart() {
    List<String> calls = new ArrayList<>();
    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> HardeningBootstrapExtension.bindSessions(recording(calls),
            Optional.of(new InMemoryJCustosVersionStore()), Optional.empty()));
    assertEquals(HardeningBootstrapExtension.MISSING_SUBJECT_ID_RESOLVER, refused.getMessage());
    assertTrue(calls.isEmpty(), "nothing is bound when the start is refused: " + calls);
  }

  @Test
  void bothRegistrationsAreBound() {
    List<String> calls = new ArrayList<>();
    HardeningBootstrapExtension.bindSessions(recording(calls),
        Optional.of(new InMemoryJCustosVersionStore()), Optional.of(resolver()));
    assertEquals(List.of("securityVersion", "subjectIdResolver"), calls);
  }

  @Test
  void theDemoRegistersEverythingTheLayerNeeds() {
    assertTrue(JCustosServiceResolver.findJCustosVersionStore().isPresent(),
        "META-INF/services/eu.jsentinel.jcustos.session.JCustosVersionStore is missing");
    assertTrue(JCustosServiceResolver.findSubjectIdResolver().isPresent(),
        "META-INF/services/eu.jsentinel.jcustos.authorization.api.SubjectIdResolver is missing");
    assertTrue(ServiceLoader.load(BootstrapExtension.class).stream()
            .anyMatch(p -> p.type() == HardeningBootstrapExtension.class),
        "HardeningBootstrapExtension is not registered as a BootstrapExtension");
  }

  @SuppressWarnings("unchecked")
  private static SubjectIdResolver<Object> resolver() {
    return (SubjectIdResolver<Object>) (SubjectIdResolver<?>) new SubjectIdResolverImpl();
  }

  private static SessionBootstrap recording(List<String> calls) {
    return (SessionBootstrap) Proxy.newProxyInstance(SessionBootstrap.class.getClassLoader(),
        new Class<?>[]{SessionBootstrap.class}, (proxy, method, args) -> {
          calls.add(method.getName());
          return method.getReturnType() == SessionBootstrap.class ? proxy : null;
        });
  }
}
