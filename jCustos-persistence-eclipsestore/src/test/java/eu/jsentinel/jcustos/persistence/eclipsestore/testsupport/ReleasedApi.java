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
package eu.jsentinel.jcustos.persistence.eclipsestore.testsupport;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Arrays;

/**
 * Calls public methods of the released artefacts that the classes under test no longer have.
 * The children of the layout tests run on the artefacts of 00.85.00 but are compiled against
 * the classes under test; since 00.86.00 (RF08-D3) these lack the account-lifecycle token
 * stores {@code passwordResetTokenStore()} and {@code emailVerificationTokenStore()} that the
 * release still uses to write and read its tables. Test support only.
 */
final class ReleasedApi {

  private ReleasedApi() {
  }

  /**
   * Invokes the public method {@code name} of {@code target} that takes {@code args.length}
   * arguments.
   *
   * @param target the object
   * @param name   the method name
   * @param args   the arguments
   * @return what the method returned
   */
  static Object call(Object target, String name, Object... args) {
    Method method = Arrays.stream(target.getClass().getMethods())
        .filter(candidate -> candidate.getName().equals(name)
            && candidate.getParameterCount() == args.length)
        .findFirst()
        .orElseThrow(() -> new IllegalStateException(
            "the released artefact has no method " + name + " with " + args.length
                + " parameters"));
    try {
      method.setAccessible(true);
      return method.invoke(target, args);
    } catch (IllegalAccessException inaccessible) {
      throw new IllegalStateException(inaccessible);
    } catch (InvocationTargetException failed) {
      if (failed.getCause() instanceof RuntimeException runtime) {
        throw runtime;
      }
      throw new IllegalStateException(failed.getCause());
    }
  }
}
