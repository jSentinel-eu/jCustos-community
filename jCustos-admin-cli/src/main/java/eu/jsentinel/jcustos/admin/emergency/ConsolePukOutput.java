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

import java.io.PrintStream;
import java.util.Arrays;
import java.util.Objects;

/**
 * Prints a new PUK in a banner to the operator's console (00.86.00, S12), like
 * {@code ConsoleBootstrapTokenOutput}: to the given {@link PrintStream}, usually
 * {@code System.out}, and intentionally not to an application logger.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class ConsolePukOutput implements PukOutput {

  static final String LINE = "============================================================";

  private final PrintStream out;

  /**
   * @param out the console; non-null
   */
  public ConsolePukOutput(PrintStream out) {
    this.out = Objects.requireNonNull(out, "out must not be null");
  }

  @Override
  public Result<Boolean, String> prepare() {
    return Result.success(true);
  }

  @Override
  public Result<String, String> emit(IssuedPuk puk) {
    Objects.requireNonNull(puk, "puk must not be null");
    char[] value = puk.puk().asChars();
    try {
      out.println();
      out.println(LINE);
      out.println("jCustos emergency access - PUK (generation " + puk.generation()
          + ", tenant " + puk.tenant().value() + ")");
      out.println();
      out.print("  ");
      out.println(value);
      out.println();
      PukOutput.CUSTODY_INSTRUCTIONS.forEach(out::println);
      out.println(LINE);
      out.println();
      out.flush();
      return out.checkError() ? Result.failure("the console could not be written")
          : Result.success("console");
    } finally {
      Arrays.fill(value, '\0');
    }
  }
}
