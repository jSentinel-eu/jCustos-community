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
package eu.jsentinel.jcustos.authentication;

import java.lang.reflect.Method;

/**
 * Tells whether a store implements an operation itself or keeps the implementation of a legacy
 * adapter class (SC055). Package-private: the public answers are
 * {@link LegacyRefreshTokenStore#isAtomic} and the two of {@link LegacyRememberMeTokenStore}.
 */
final class DefaultMethodProbe {

  private DefaultMethodProbe() {
  }

  /**
   * Whether the public method {@code name(parameters)} of {@code target}'s class is declared
   * below {@code adapter}, that is, by a subclass that replaced the adapter's implementation.
   * A method the class cannot resolve counts as not overridden (fail closed).
   *
   * @param target     the store; non-null
   * @param adapter    the adapter class whose implementation would be kept
   * @param name       the method name
   * @param parameters the parameter types
   * @return {@code true} when a subclass of {@code adapter} declares the method
   */
  static boolean overridesBelow(Object target, Class<?> adapter, String name,
                                Class<?>... parameters) {
    try {
      Method method = target.getClass().getMethod(name, parameters);
      return method.getDeclaringClass() != adapter && adapter.isAssignableFrom(
          method.getDeclaringClass()) && !method.isDefault();
    } catch (NoSuchMethodException unexpected) {
      return false;
    }
  }
}
