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
package eu.jsentinel.jcustos.admin.cli;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.admin.emergency.EmergencyAccessBackend;
import eu.jsentinel.jcustos.admin.emergency.EmergencyAccessBackendFactory;

/**
 * The factory a test registers through {@code META-INF/services}, as an application would;
 * {@link #next} is the backend it opens.
 */
public final class TestBackendFactory implements EmergencyAccessBackendFactory {

  /** The backend the next {@link #open()} returns; {@code null} makes it fail. */
  static volatile EmergencyAccessBackend next;

  @Override
  public Result<EmergencyAccessBackend, String> open() {
    EmergencyAccessBackend backend = next;
    return backend == null ? Result.failure("no data directory configured")
        : Result.success(backend);
  }
}
