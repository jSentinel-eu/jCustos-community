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

import java.util.List;

/**
 * Shows a new PUK to the operator exactly once (00.86.00, S12), after the pattern of
 * {@code eu.jsentinel.jcustos.bootstrap.BootstrapTokenOutput}: on the console
 * ({@link ConsolePukOutput}) or in an owner-only file whose path alone is printed
 * ({@link FilePukOutput}). The PUK never goes to an application logger.
 *
 * <p>The host command calls {@link #prepare()} before it changes anything, so that a PUK that
 * replaces a used one can always be shown; only then does it run the command and call
 * {@link #emit}. When {@link #emit} fails nevertheless, the command falls back to the console,
 * because a PUK that is shown nowhere would be lost.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public interface PukOutput {

  /** The instructions printed with every new PUK. */
  List<String> CUSTODY_INSTRUCTIONS = List.of(
      "Print this PUK, seal the printout and keep it offline - not beside the server and",
      "not in the password store that holds the host accounts. It is shown only this once.",
      "The next emergency enrolment uses it up and shows its successor.");

  /**
   * Checks before the command runs that {@link #emit} can succeed.
   *
   * @return success, or a short description of why the PUK could not be shown
   */
  Result<Boolean, String> prepare();

  /**
   * Shows the PUK. Does not destroy it.
   *
   * @param puk the PUK; non-null
   * @return a short description of where the PUK went, or why it could not be shown
   */
  Result<String, String> emit(IssuedPuk puk);
}
