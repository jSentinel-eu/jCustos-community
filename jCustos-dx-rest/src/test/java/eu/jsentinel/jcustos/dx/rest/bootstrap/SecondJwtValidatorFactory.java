/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.dx.rest.bootstrap;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.jwt.api.JwtValidationError;
import eu.jsentinel.jcustos.jwt.api.JwtValidator;
import eu.jsentinel.jcustos.jwt.api.JwtValidatorFactory;
import eu.jsentinel.jcustos.jwt.api.JwtValidatorSpec;

/**
 * SC100 test factory: a real second {@link JwtValidatorFactory} whose validator refuses every
 * token. It is visible only through a service file that
 * {@code JwtValidatorFactoryAmbiguityBootstrapTest} writes into its own directory and puts on
 * the thread context class loader.
 */
public class SecondJwtValidatorFactory implements JwtValidatorFactory {

  @Override
  public JwtValidator create(JwtValidatorSpec spec) {
    return compactJwt -> Result.failure(new JwtValidationError.MalformedJwt("second factory"));
  }
}
