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
import eu.jsentinel.jcustos.events.api.JCustosEventCategory;

import java.util.Objects;

/**
 * An envelope was moved to the dead-letter store (Konzept §293). Short name
 * for the Konzept's {@code JCustosEventDeadLetteredEvent}.
 *
 * @param metadata variable per-instance metadata
 * @param envelopeId the dead-lettered envelope id
 * @param reason structured dead-letter reason code
 * @param unauthenticated {@link Boolean#TRUE} if the dead-lettered envelope
 *     was rejected before it was authenticated
 *     ({@code JCustosEventVerificationResult.envelopeAuthenticated()} was
 *     {@code false}), {@code null} otherwise (since 00.87.00, SL156). The
 *     flag lets a listener tell the dead-letter twin of a rejection that
 *     anyone can cause without a key from one about an authenticated
 *     envelope — see
 *     {@code SelfObservabilityEvents.isUnauthenticatedRejection}. Neither the
 *     reason nor the {@code unverified:} prefix of the id can tell: the
 *     reason {@code PRODUCER_NOT_ALLOWED} stands for both kinds, and the id
 *     of an authenticated envelope is chosen by its sender. A {@code null}
 *     flag is left out of the canonical form, so a dead letter of an
 *     authenticated envelope canonicalises as before; {@link Boolean#FALSE}
 *     is normalised to {@code null} for the same reason
 * @since 00.75.00
 */
@ExperimentalJCustosApi
public record DeadLetteredEvent(EventMetadata metadata, String envelopeId, String reason,
    Boolean unauthenticated)
    implements EventBusSelfObservabilityEvent {

  public static final EventType TYPE = EventType.of("DeadLettered");

  public DeadLetteredEvent {
    Objects.requireNonNull(metadata, "metadata");
    // One canonical form per fact: an authenticated envelope is always the
    // absent component, never an explicit false.
    if (!Boolean.TRUE.equals(unauthenticated)) {
      unauthenticated = null;
    }
  }

  /**
   * A dead letter of an authenticated envelope — the form before 00.87.00.
   *
   * @param metadata variable per-instance metadata
   * @param envelopeId the dead-lettered envelope id
   * @param reason structured dead-letter reason code
   */
  public DeadLetteredEvent(EventMetadata metadata, String envelopeId, String reason) {
    this(metadata, envelopeId, reason, null);
  }

  /**
   * Whether the dead-lettered envelope was rejected before it was
   * authenticated.
   *
   * @return {@code true} iff {@link #unauthenticated()} is {@link Boolean#TRUE}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public boolean envelopeUnauthenticated() {
    return Boolean.TRUE.equals(unauthenticated);
  }

  @Override
  public EventType eventType() {
    return TYPE;
  }

  @Override
  public JCustosEventCategory category() {
    return JCustosEventCategory.INTEGRITY;
  }
}
