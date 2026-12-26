/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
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
package eu.jsentinel.jcustos.credential;

import eu.jsentinel.jcustos.credential.password.PasswordHashingService;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A real {@link PasswordHashingService} behind a JDK proxy that counts the KDF runs of
 * verifications - {@code verify} and {@code verifyAgainstNothing} - and of hashes (SL043,
 * SL046). Every call goes to the real pipeline; nothing is answered by the proxy itself.
 */
public final class CountingHashing {

  /** Verifications - real and dummy - handed to the pipeline. */
  public final AtomicInteger verifications = new AtomicInteger();
  /** Dummy verifications ({@code verifyAgainstNothing}) among {@link #verifications}. */
  public final AtomicInteger dummyVerifications = new AtomicInteger();
  /** Hashes handed to the pipeline. */
  public final AtomicInteger hashes = new AtomicInteger();
  /** The counting service. */
  public final PasswordHashingService service;

  public CountingHashing(PasswordHashingService delegate) {
    this.service = (PasswordHashingService) Proxy.newProxyInstance(
        PasswordHashingService.class.getClassLoader(),
        new Class<?>[] {PasswordHashingService.class},
        (proxy, method, args) -> {
          switch (method.getName()) {
            case "verify" -> verifications.incrementAndGet();
            case "verifyAgainstNothing" -> {
              verifications.incrementAndGet();
              dummyVerifications.incrementAndGet();
            }
            case "hash" -> hashes.incrementAndGet();
            default -> {
              // not counted
            }
          }
          try {
            return method.invoke(delegate, args);
          } catch (InvocationTargetException thrown) {
            throw thrown.getCause();
          }
        });
  }

  /** Sets every counter back to zero. */
  public void reset() {
    verifications.set(0);
    dummyVerifications.set(0);
    hashes.set(0);
  }
}
