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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.events.api.EventMetadata;
import eu.jsentinel.jcustos.events.api.EventType;
import eu.jsentinel.jcustos.events.api.JCustosEvent;
import eu.jsentinel.jcustos.events.api.JCustosEventCategory;

import java.util.Objects;

/**
 * An OAuth2 callback presented an invalid, expired or already-consumed
 * {@code state} (Konzept §13.2 {@code oauth2/state-already-consumed} /
 * {@code oauth2/state-invalid-or-expired}, V00.77). This is a security signal —
 * a likely CSRF / replay attempt against the callback. The payload is only the
 * stable reason code; the state value itself is never carried.
 *
 * @param metadata variable per-instance metadata
 * @param reason   the stable reason code
 * @deprecated since 00.87.00, for removal (SL183, decision SL183-D3): no component of jCustos
 *     has ever published this type, so a listener or metric built on it never fired. Since 00.87.00
 *     the shipped OAuth2/OIDC adapters record a refused callback as a {@code LoginFailed} audit
 *     event with the reason {@code oauth2/state-invalid}, throttled per reason and client address,
 *     through {@code eu.jsentinel.jcustos.oauth2.FederatedLoginAudit}; consume those from the audit
 *     service instead.
 * @since 00.77.00
 */
@Deprecated(since = "00.87.00", forRemoval = true)
@ExperimentalJCustosApi
public record OAuth2StateInvalidEvent(EventMetadata metadata, String reason)
    implements JCustosEvent {

  public static final EventType TYPE = EventType.of("OAuth2StateInvalid");

  public OAuth2StateInvalidEvent {
    Objects.requireNonNull(metadata, "metadata");
    Objects.requireNonNull(reason, "reason");
  }

  @Override
  public EventType eventType() {
    return TYPE;
  }

  @Override
  public JCustosEventCategory category() {
    return JCustosEventCategory.AUTHORIZATION;
  }
}
