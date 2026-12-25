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
import java.util.List;
import java.util.Objects;
import java.util.function.Consumer;

/**
 * The listener of {@link CredentialChangeListener#composite}: every participant
 * receives the change through the method the composite was called with.
 */
final class CompositeCredentialChangeListener implements CredentialChangeListener {

  private final List<CredentialChangeListener> listeners;

  CompositeCredentialChangeListener(List<CredentialChangeListener> listeners) {
    this.listeners = List.copyOf(listeners);
  }

  @Override
  public void credentialChanged(String username, Cause cause, Instant at) {
    each(listener -> listener.credentialChanged(username, cause, at));
  }

  @Override
  public void credentialChanged(TenantId tenant, String username, Cause cause, Instant at) {
    Objects.requireNonNull(tenant, "tenant");
    each(listener -> listener.credentialChanged(tenant, username, cause, at));
  }

  private void each(Consumer<CredentialChangeListener> call) {
    RuntimeException first = null;
    for (CredentialChangeListener listener : listeners) {
      try {
        call.accept(listener);
      } catch (RuntimeException failure) {
        if (first == null) {
          first = failure;
        } else {
          first.addSuppressed(failure);
        }
      }
    }
    if (first != null) {
      throw first;
    }
  }
}
