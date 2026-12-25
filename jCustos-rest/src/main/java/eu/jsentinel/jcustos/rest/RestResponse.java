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
package eu.jsentinel.jcustos.rest;

import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Objects;

/**
 * Minimal framework-independent REST response abstraction.
 */
public interface RestResponse {

  /**
   * Sets the response status.
   *
   * @param statusCode HTTP status code
   */
  void status(int statusCode);

  /**
   * Sets the response status from the {@link HttpStatus} constant, so callers need not reach
   * for {@link HttpStatus#code()} themselves. It delegates to {@link #status(int)}, which stays
   * the one method an adapter implements; adapters therefore need no change.
   *
   * @param status HTTP status; non-{@code null}
   * @throws NullPointerException if {@code status} is {@code null}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default void status(HttpStatus status) {
    status(Objects.requireNonNull(status, "status").code());
  }

  /**
   * Sets the response body.
   *
   * @param body response body
   */
  void body(String body);

  /**
   * Sets a response header.
   * <p>
   * Implementations <b>must</b> emit the header on the HTTP response. The framework relies on
   * it for security-relevant answers: the RFC 7235 {@code WWW-Authenticate} challenge of every
   * {@code 401} ({@code StepUp}, {@code SessionStale}, {@code Bearer}), {@code Retry-After} of a
   * throttled request, {@code Cache-Control: no-store} on credentials and secrets, and the
   * {@code Allow} and {@code Content-Type} of the second-factor and administration handlers.
   * A response that discarded them would let a client miss a step-up or retry against a
   * lockout without any sign on the server.
   * <p>
   * Until 00.86.00 this was a default method that did nothing, so an adapter that did not
   * override it lost every header silently (ER48). Since 00.87.00 the method is abstract and an
   * adapter without it no longer compiles. An adapter compiled against an older version still
   * resolves the call to no implementation and fails with {@link AbstractMethodError} at the
   * first header it is asked to write, so it fails closed instead of answering without the
   * challenge.
   *
   * @param name  header name; non-{@code null}, non-blank
   * @param value header value; non-{@code null}
   */
  void header(String name, String value);
}
