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
package eu.jsentinel.jcustos.authorization;

import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.vaadin.VaadinJCustosVersionContext;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC058 (JS-SEC-117, CWE-532): {@link LoginSessionRotation.Outcome} and the version snapshot
 * print the {@link SessionRef} of their session ids; the accessors keep the ids.
 */
@DisplayName("SC058 - LoginSessionRotation.Outcome prints session references")
class LoginSessionRotationOutcomeToStringTest {

  private static final String BEFORE = "JSESSIONID-raw-1";
  private static final String AFTER = "JSESSIONID-raw-1-NEW";

  @Test
  @DisplayName("neither live id prints; both references do; the accessors return the ids")
  void outcomePrintsReferences() {
    LoginSessionRotation.Outcome outcome =
        new LoginSessionRotation.Outcome(true, true, BEFORE, AFTER, 0);

    String text = outcome.toString();

    assertFalse(text.contains(BEFORE), text);
    assertFalse(text.contains(AFTER), text);
    assertTrue(text.contains("previousSessionRef=" + SessionRef.of(BEFORE)), text);
    assertTrue(text.contains("currentSessionRef=" + SessionRef.of(AFTER)), text);
    assertEquals(BEFORE, outcome.previousSessionId());
    assertEquals(AFTER, outcome.currentSessionId());
  }

  @Test
  @DisplayName("an outcome without a session prints null references and does not throw")
  void outcomeWithoutSession() {
    String text = new LoginSessionRotation.Outcome(false, false, null, null).toString();

    assertTrue(text.contains("previousSessionRef=null"), text);
    assertTrue(text.contains("currentSessionRef=null"), text);
  }

  @Test
  @DisplayName("a snapshot recorded with a raw id prints its reference; a reference prints unchanged")
  void snapshotPrintsReference() {
    String raw = new VaadinJCustosVersionContext.Snapshot(SubjectId.of("alice"), TenantId.DEFAULT,
        JCustosVersion.INITIAL, BEFORE).toString();
    String ref = new VaadinJCustosVersionContext.Snapshot(SubjectId.of("alice"), TenantId.DEFAULT,
        JCustosVersion.INITIAL, SessionRef.of(BEFORE)).toString();

    assertFalse(raw.contains(BEFORE), raw);
    assertTrue(raw.contains(SessionRef.of(BEFORE)), raw);
    assertEquals(raw, ref, "SessionRef.of is idempotent");
  }
}
