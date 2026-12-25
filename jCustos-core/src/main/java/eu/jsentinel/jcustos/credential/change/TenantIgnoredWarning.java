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

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;

import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The once-per-class WARN of
 * {@link CredentialChangeListener#credentialChanged(eu.jsentinel.jcustos.authorization.api.tenant.TenantId, String, CredentialChangeListener.Cause, java.time.Instant)}
 * for a listener that receives a tenant it cannot see (SC002).
 */
final class TenantIgnoredWarning {

  /** Log code of the warning. */
  static final String CODE = "credential/change-tenant-ignored";

  private static final Set<String> WARNED = ConcurrentHashMap.newKeySet();

  private TenantIgnoredWarning() {
  }

  /**
   * Logs the warning for {@code listenerClass} unless it was logged before.
   *
   * @return {@code true} when this call logged it
   */
  static boolean warnOnce(Class<?> listenerClass, CredentialChangeListener.Cause cause) {
    Objects.requireNonNull(listenerClass, "listenerClass");
    String name = listenerClass.getName();
    if (!WARNED.add(name)) {
      return false;
    }
    HasLogger.staticLogger().warn("{}: the listener {} implements only the credential change "
            + "without a tenant; the change {} of an account outside the default tenant reaches "
            + "it without its tenant, so sessions and tokens it ends are those of the tenant it "
            + "was built for. Override credentialChanged(TenantId, String, Cause, Instant).",
        CODE, LogFieldScrubber.scrub(name), cause);
    return true;
  }

  /** Package-visible for tests: whether the warning was logged for {@code listenerClass}. */
  static boolean warned(Class<?> listenerClass) {
    return WARNED.contains(listenerClass.getName());
  }
}
