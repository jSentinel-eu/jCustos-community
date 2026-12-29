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
package eu.jsentinel.jcustos.dx.bootstrap;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.jwt.api.JwtValidationError;
import eu.jsentinel.jcustos.jwt.api.JwtValidator;
import eu.jsentinel.jcustos.jwt.api.JwtValidatorFactory;
import eu.jsentinel.jcustos.jwt.api.JwtValidatorSpec;

import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * SC076 test factory: a real {@link JwtValidatorFactory} that counts how often it builds a
 * validator. It is visible only through a service file that {@code JwtBootstrapTest} writes into
 * its own directory and puts on the thread context class loader.
 */
public class CountingJwtValidatorFactory implements JwtValidatorFactory {

  /** How often any factory of this family was asked for a validator. */
  public static final AtomicInteger CREATED = new AtomicInteger();

  /** SC176: the spec the bootstrap handed over last. */
  public static final AtomicReference<JwtValidatorSpec> LAST_SPEC = new AtomicReference<>();

  @Override
  public JwtValidator create(JwtValidatorSpec spec) {
    CREATED.incrementAndGet();
    LAST_SPEC.set(spec);
    return compactJwt -> Result.failure(new JwtValidationError.MalformedJwt("counting factory"));
  }

  /** A second, distinct implementation. */
  public static final class Second extends CountingJwtValidatorFactory {
  }

  /** SC100: a registered implementation whose constructor fails. */
  public static final class Failing extends CountingJwtValidatorFactory {
    /** Always throws, as a factory with a broken static set-up would. */
    public Failing() {
      throw new IllegalStateException("broken factory");
    }
  }
}
