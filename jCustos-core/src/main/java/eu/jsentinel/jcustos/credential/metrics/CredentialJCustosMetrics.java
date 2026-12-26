/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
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
package eu.jsentinel.jcustos.credential.metrics;

/**
 * Backend-neutral sink for {@link CredentialMetricEvent}s.
 *
 * <p>The SPI assumes no specific metrics framework: an implementation
 * may forward to any exporter (Micrometer, OpenTelemetry, Statsd,
 * Prometheus). {@link NoOpCredentialJCustosMetrics} records nothing.</p>
 *
 * <p>Implementations <strong>must</strong> swallow exceptions
 * internally; a caller on a security-critical path must not be blocked
 * by a metrics-backend hiccup (CWE-778). The {@link #publish} contract
 * documents this — failed publish calls are absorbed silently.</p>
 *
 * <p><strong>Not wired in this release</strong> (SL117, CWE-684): no code of
 * the framework publishes a {@link CredentialMetricEvent} or accepts a
 * {@code CredentialJCustosMetrics} - neither {@code DefaultPasswordHashingService}
 * nor a bootstrap, builder or {@code ServiceLoader} registration takes one. The
 * types are a published SPI shape only; an exporter implemented against it
 * receives events only from application code that publishes them itself. See
 * {@code docs/security/credentials/standards/gaps.md}.</p>
 */
public interface CredentialJCustosMetrics {

  /**
   * Records one event. Implementations <em>must not</em> throw; if
   * the backend is unavailable, swallow the failure.
   */
  void publish(CredentialMetricEvent event);
}
