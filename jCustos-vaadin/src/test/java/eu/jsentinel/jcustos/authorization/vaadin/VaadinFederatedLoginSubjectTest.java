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
package eu.jsentinel.jcustos.authorization.vaadin;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts;
import eu.jsentinel.jcustos.oidc.api.FederatedSubject;
import com.vaadin.flow.internal.CurrentInstance;
import com.vaadin.flow.server.VaadinSession;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * B4 (TOTP/bridge concept B.1, item 4): the session keeps the {@code iss}/{@code sub} of its
 * federated login next to the facts, under the same subject binding. A real
 * {@link VaadinSession} subclass holds the attributes; no mocking framework.
 */
@DisplayName("B4 — VaadinFederatedLogin keeps the subject at the identity provider")
class VaadinFederatedLoginSubjectTest {

  private static final String ISSUER = "https://idp.example";
  private static final FederatedLoginFacts FACTS =
      new FederatedLoginFacts(ISSUER, Optional.of("phr"), List.of("hwk"), Optional.empty());

  /** Strong reference: CurrentInstance holds the session weakly. */
  private InMemorySession session;

  @BeforeEach
  void bind() {
    CurrentInstance.clearAll();
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    JCustosServiceResolver.<String>setSubjectIdResolver(SubjectId::of);
    SubjectStores.setSubjectStore(new VaadinSessionSubjectStore());
    session = new InMemorySession();
    VaadinSession.setCurrent(session);
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
  }

  @AfterEach
  void clear() {
    CurrentInstance.clearAll();
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  @Test
  @DisplayName("record(facts, subject) keeps iss/sub; currentSubject returns them with the facts")
  void recordWithSubject() {
    FederatedSubject upstream = new FederatedSubject(ISSUER, "sub-alice");

    assertTrue(VaadinFederatedLogin.record(FACTS, upstream).isSuccess());

    assertEquals(Optional.of(FACTS), VaadinFederatedLogin.current());
    assertEquals(Optional.of(upstream), VaadinFederatedLogin.currentSubject());
  }

  @Test
  @DisplayName("record(facts) alone keeps no subject: no step-up at the identity provider is offered")
  void recordWithoutSubject() {
    assertTrue(VaadinFederatedLogin.record(FACTS).isSuccess());

    assertEquals(Optional.of(FACTS), VaadinFederatedLogin.current());
    assertEquals(Optional.empty(), VaadinFederatedLogin.currentSubject());
  }

  @Test
  @DisplayName("a subject of another issuer than the facts is refused and nothing is recorded")
  void otherIssuerRefused() {
    assertEquals("the subject names another issuer than the facts",
        VaadinFederatedLogin.record(FACTS, new FederatedSubject("https://other.example", "sub-alice"))
            .fold(ok -> "", e -> e));

    assertEquals(Optional.empty(), VaadinFederatedLogin.current());
    assertEquals(Optional.empty(), VaadinFederatedLogin.currentSubject());
  }

  @Test
  @DisplayName("the subject belongs to the local subject of the login, not to whoever is bound later")
  void boundToTheLocalSubject() {
    VaadinFederatedLogin.record(FACTS, new FederatedSubject(ISSUER, "sub-alice"));

    SubjectStores.subjectStore().setCurrentSubject("mallory", String.class);

    assertEquals(Optional.empty(), VaadinFederatedLogin.currentSubject());
  }

  @Test
  @DisplayName("a later record replaces the subject; clear removes it")
  void replacedAndCleared() {
    VaadinFederatedLogin.record(FACTS, new FederatedSubject(ISSUER, "sub-alice"));
    VaadinFederatedLogin.record(FACTS);
    assertEquals(Optional.empty(), VaadinFederatedLogin.currentSubject(),
        "a login recorded without a subject must not inherit the subject of an earlier one");

    VaadinFederatedLogin.record(FACTS, new FederatedSubject(ISSUER, "sub-alice"));
    VaadinFederatedLogin.clear();
    assertEquals(Optional.empty(), VaadinFederatedLogin.currentSubject());
  }

  @Test
  @DisplayName("the subject survives the serialisation of the session")
  void survivesSerialization() throws IOException, ClassNotFoundException {
    FederatedSubject upstream = new FederatedSubject(ISSUER, "sub-alice");
    VaadinFederatedLogin.record(FACTS, upstream);
    Object attribute = session.getAttribute(VaadinFederatedLogin.SESSION_ATTRIBUTE);

    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
      out.writeObject(attribute);
    }
    Object restored;
    try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
      restored = in.readObject();
    }
    session.setAttribute(VaadinFederatedLogin.SESSION_ATTRIBUTE, restored);

    assertEquals(Optional.of(upstream), VaadinFederatedLogin.currentSubject());
    assertEquals(Optional.of(FACTS), VaadinFederatedLogin.current());
  }

  /** A {@link VaadinSession} whose attributes live in a map. */
  private static final class InMemorySession extends VaadinSession {
    private final Map<Object, Object> attributes = new HashMap<>();

    private InMemorySession() {
      super(null);
    }

    @Override
    public void setAttribute(String name, Object value) {
      if (value == null) {
        attributes.remove(name);
      } else {
        attributes.put(name, value);
      }
    }

    @Override
    public <T> void setAttribute(Class<T> type, T value) {
      if (value == null) {
        attributes.remove(type);
      } else {
        attributes.put(type, value);
      }
    }

    @Override
    public Object getAttribute(String name) {
      return attributes.get(name);
    }

    @Override
    public <T> T getAttribute(Class<T> type) {
      return type.cast(attributes.get(type));
    }
  }
}
