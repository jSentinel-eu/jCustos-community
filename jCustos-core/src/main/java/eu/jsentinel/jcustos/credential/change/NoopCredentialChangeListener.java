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
package eu.jsentinel.jcustos.credential.change;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

import java.time.Instant;
import java.util.Objects;

/** The listener of {@link CredentialChangeListener#noop()}: both methods do nothing, no WARN. */
final class NoopCredentialChangeListener implements CredentialChangeListener {

  static final NoopCredentialChangeListener INSTANCE = new NoopCredentialChangeListener();

  private NoopCredentialChangeListener() {
  }

  @Override
  public void credentialChanged(String username, Cause cause, Instant at) {
    // nothing to retire
  }

  @Override
  public void credentialChanged(TenantId tenant, String username, Cause cause, Instant at) {
    Objects.requireNonNull(tenant, "tenant");
  }
}
