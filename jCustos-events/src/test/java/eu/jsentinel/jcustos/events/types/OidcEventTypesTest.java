package eu.jsentinel.jcustos.events.types;

/*-
 * #%L
 * jCustos Events — Security Event Bus core
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.EventId;
import eu.jsentinel.jcustos.events.api.EventMetadata;
import eu.jsentinel.jcustos.events.api.JCustosEventCategory;
import eu.jsentinel.jcustos.events.api.JCustosEventSeverity;
import eu.jsentinel.jcustos.events.codec.CanonicalJCustosEventPayload;
import eu.jsentinel.jcustos.events.codec.RecordReflectionCanonicalizer;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;

@DisplayName("V00.78 OIDC event types canonicalise only non-secret fields (no tokens/claims)")
// SL183-D3: the deprecated, never-published types stay covered until their removal
@SuppressWarnings("removal")
class OidcEventTypesTest {

  private final RecordReflectionCanonicalizer canonicalizer = new RecordReflectionCanonicalizer();

  private static EventMetadata meta() {
    return new EventMetadata(EventId.of("evt-1"), TenantId.DEFAULT, SubjectId.of("system"),
        Instant.parse("2026-06-26T12:00:00Z"), JCustosEventSeverity.INFO);
  }

  @Test
  @DisplayName("IdTokenValidated carries the issuer only")
  void idTokenValidated() {
    CanonicalJCustosEventPayload p = canonicalizer.canonicalize(
        new IdTokenValidatedEvent(meta(), "https://idp.example/"));
    assertEquals("IdTokenValidated", p.eventType());
    assertEquals(JCustosEventCategory.TOKEN.name(), p.category());
    assertEquals(Set.of("issuer"), p.attributes().keySet());
  }

  @Test
  @DisplayName("IdTokenValidationFailed carries the stable error code only")
  void idTokenValidationFailed() {
    CanonicalJCustosEventPayload p = canonicalizer.canonicalize(
        new IdTokenValidationFailedEvent(meta(), "oidc/nonce-mismatch"));
    assertEquals(Set.of("errorCode"), p.attributes().keySet());
    assertEquals("oidc/nonce-mismatch", p.attributes().get("errorCode"));
  }

  @Test
  @DisplayName("OidcLoginSucceeded is an AUTHENTICATION event carrying the issuer only")
  void loginSucceeded() {
    CanonicalJCustosEventPayload p = canonicalizer.canonicalize(
        new OidcLoginSucceededEvent(meta(), "https://idp.example/"));
    assertEquals(JCustosEventCategory.AUTHENTICATION.name(), p.category());
    assertEquals(Set.of("issuer"), p.attributes().keySet());
  }

  @Test
  @DisplayName("OidcLogout is a SESSION event carrying the issuer only")
  void logout() {
    CanonicalJCustosEventPayload p = canonicalizer.canonicalize(
        new OidcLogoutEvent(meta(), "https://idp.example/"));
    assertEquals(JCustosEventCategory.SESSION.name(), p.category());
    assertEquals(Set.of("issuer"), p.attributes().keySet());
  }
}
