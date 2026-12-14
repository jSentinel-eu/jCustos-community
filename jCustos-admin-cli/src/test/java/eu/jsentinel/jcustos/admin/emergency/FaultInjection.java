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

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.concurrent.Callable;

/**
 * Wraps a real implementation in a JDK dynamic proxy that lets a test fail chosen calls - a
 * store that throws after or instead of writing, a link store that is down. Every other call
 * reaches the real implementation. No mocking library.
 */
public final class FaultInjection {

  private FaultInjection() {
  }

  /** Decides one call; {@code proceed} runs it on the real implementation. */
  @FunctionalInterface
  public interface Interceptor {

    /**
     * @param method  the called method
     * @param args    its arguments, {@code null} for none
     * @param proceed runs the call on the real implementation
     * @return the answer of the call
     * @throws Exception the failure the test injects, or the one of the real call
     */
    Object invoke(Method method, Object[] args, Callable<Object> proceed) throws Exception;
  }

  /**
   * @param type        the interface; non-null
   * @param delegate    the real implementation; non-null
   * @param interceptor decides every call but those of {@link Object}; non-null
   * @param <T>         the interface type
   * @return the proxy
   */
  public static <T> T intercept(Class<T> type, T delegate, Interceptor interceptor) {
    return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type},
        (proxy, method, args) -> {
          Callable<Object> proceed = () -> call(delegate, method, args);
          if (method.getDeclaringClass() == Object.class) {
            return proceed.call();
          }
          return interceptor.invoke(method, args, proceed);
        }));
  }

  private static Object call(Object delegate, Method method, Object[] args) throws Exception {
    try {
      return method.invoke(delegate, args);
    } catch (InvocationTargetException thrown) {
      if (thrown.getCause() instanceof Exception exception) {
        throw exception;
      }
      if (thrown.getCause() instanceof Error error) {
        throw error;
      }
      throw thrown;
    }
  }
}
