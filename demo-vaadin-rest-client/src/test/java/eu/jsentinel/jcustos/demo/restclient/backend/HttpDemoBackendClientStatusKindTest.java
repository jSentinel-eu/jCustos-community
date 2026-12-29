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
package eu.jsentinel.jcustos.demo.restclient.backend;

import com.svenruppert.dependencies.core.net.HttpStatus;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * V00.87.00 SP02: the backend status is classified through {@link HttpStatus}; the mapping of
 * the former {@code int} switch is kept, including codes the enum does not list.
 */
@DisplayName("HttpDemoBackendClient classifies backend statuses through HttpStatus")
class HttpDemoBackendClientStatusKindTest {

  @Test
  @DisplayName("the named client errors keep their kind")
  void namedClientErrors() {
    assertEquals(BackendException.Kind.Unauthenticated, kind(HttpStatus.UNAUTHORIZED));
    assertEquals(BackendException.Kind.Forbidden, kind(HttpStatus.FORBIDDEN));
    assertEquals(BackendException.Kind.NotFound, kind(HttpStatus.NOT_FOUND));
    assertEquals(BackendException.Kind.BadRequest, kind(HttpStatus.BAD_REQUEST));
    assertEquals(BackendException.Kind.BadRequest, kind(HttpStatus.METHOD_NOT_ALLOWED));
    assertEquals(BackendException.Kind.BadRequest, kind(HttpStatus.UNSUPPORTED_MEDIA_TYPE));
    assertEquals(BackendException.Kind.Conflict, kind(HttpStatus.CONFLICT));
  }

  @Test
  @DisplayName("every server error is a ServerError, every other status a Transport failure")
  void remainingStatuses() {
    assertEquals(BackendException.Kind.ServerError, kind(HttpStatus.INTERNAL_SERVER_ERROR));
    assertEquals(BackendException.Kind.ServerError, kind(HttpStatus.BAD_GATEWAY));
    assertEquals(BackendException.Kind.Transport, kind(HttpStatus.TOO_MANY_REQUESTS));
    assertEquals(BackendException.Kind.Transport, kind(HttpStatus.FOUND));
  }

  @Test
  @DisplayName("a code the enum does not list is classified by its range alone")
  void unlistedCodes() {
    assertEquals(BackendException.Kind.ServerError, HttpDemoBackendClient.kindOf(599));
    assertEquals(BackendException.Kind.ServerError, HttpDemoBackendClient.kindOf(600));
    assertEquals(BackendException.Kind.Transport, HttpDemoBackendClient.kindOf(299));
  }

  private static BackendException.Kind kind(HttpStatus status) {
    return HttpDemoBackendClient.kindOf(status.code());
  }
}
