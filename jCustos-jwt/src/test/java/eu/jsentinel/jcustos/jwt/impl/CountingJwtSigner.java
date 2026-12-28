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
package eu.jsentinel.jcustos.jwt.impl;

/*-
 * #%L
 * jCustos JWT — standardized JWT validation
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 * 
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 * 
 * https://joinup.ec.europa.eu/software/page/eupl
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */

import eu.jsentinel.jcustos.jwt.api.JwtSigner;
import eu.jsentinel.jcustos.jwt.api.JwtSigningKey;

import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * SC076 test provider: a second, real {@link JwtSigner} that counts how often it is handed a
 * key. It is registered only through a service file the resolution test writes into its own
 * directory, so no other test sees it.
 */
public final class CountingJwtSigner implements JwtSigner {

  /** How often {@code sign} was called in the class loader that loaded this class. */
  public static final AtomicInteger SIGN_CALLS = new AtomicInteger();

  @Override
  public String sign(Map<String, Object> claims, JwtSigningKey key) {
    SIGN_CALLS.incrementAndGet();
    return "counting.signer.assertion";
  }

  @Override
  public String sign(Map<String, Object> claims, JwtSigningKey key, String type) {
    return sign(claims, key);
  }
}
