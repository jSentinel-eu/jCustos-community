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
package eu.jsentinel.jcustos.authorization;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.io.Serial;

import static java.util.Objects.requireNonNull;

/**
 * Ends a navigation whose access check could not be carried out (SC095, CWE-209, CWE-497).
 * <p>
 * When the evaluator of a restriction cannot be instantiated or throws while it decides - a
 * policy backend that is unreachable, a resolver that fails - the authorisation listener
 * denies the navigation (fail closed), logs the exception at ERROR under a fresh
 * {@linkplain ErrorReference reference} and reroutes to the error view for
 * {@link SecurityException} with this exception. Until 00.87.00 the evaluator's exception left
 * the listener unhandled, and Vaadin's {@code InternalServerError} wrote its message or root
 * cause into the page - in production mode as well: host names, JDBC URLs, class names.
 * <p>
 * The exception carries the reference and nothing else: no cause, because
 * {@code InternalServerError} walks the cause chain and shows its end, and a fixed message
 * {@code "Access check failed, reference <ref>"}. As a {@link SecurityException} it reaches the
 * error view an application registered for denials; the starter's error views show the
 * reference.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public class NavigationCheckFailedException extends SecurityException {

  @Serial
  private static final long serialVersionUID = 4183302917735127481L;

  /** Prefix of the message; the reference follows. */
  public static final String MESSAGE_PREFIX = "Access check failed, reference ";

  private final String reference;

  /**
   * Creates the exception for a logged failure.
   *
   * @param reference the reference the failure was logged under; non-null
   */
  public NavigationCheckFailedException(String reference) {
    super(MESSAGE_PREFIX + requireNonNull(reference, "reference must not be null"));
    this.reference = reference;
  }

  /**
   * The reference the failure was logged under.
   *
   * @return the reference, never {@code null}
   */
  public String reference() {
    return reference;
  }
}
