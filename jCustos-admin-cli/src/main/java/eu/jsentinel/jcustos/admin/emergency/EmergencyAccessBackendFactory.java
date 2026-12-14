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
package eu.jsentinel.jcustos.admin.emergency;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * Opens the {@link EmergencyAccessBackend} of an application (00.86.00, S12). The application
 * registers exactly one implementation in
 * {@code META-INF/services/eu.jsentinel.jcustos.admin.emergency.EmergencyAccessBackendFactory}
 * of its distribution; {@code JCustosAdminCli} loads it through {@link java.util.ServiceLoader}
 * and refuses to run with none or with several.
 *
 * <p>The factory reads the application's own configuration - system properties, environment,
 * configuration files - exactly as the application does at start-up.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface EmergencyAccessBackendFactory {

  /**
   * @return the opened backend, or a short, secret-free description of why it cannot be opened
   */
  Result<EmergencyAccessBackend, String> open();
}
