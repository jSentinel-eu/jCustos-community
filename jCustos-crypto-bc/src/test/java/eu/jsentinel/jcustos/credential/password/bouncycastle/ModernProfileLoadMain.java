/*-
 * #%L
 * Security Crypto — BouncyCastle
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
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
package eu.jsentinel.jcustos.credential.password.bouncycastle;

import eu.jsentinel.jcustos.credential.PublicFailureType;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Entry point of the JVM that {@link ModernProfileSmallHeapForkTest} forks:
 * builds {@link BouncyCastleHashingServices#modern()} with its default
 * budget, fires N concurrent {@code verifyAgainstNothing} calls and prints
 * {@code answered=… shed=… oom=… other=…}. Exits 1 when any call failed with
 * an error or an exception.
 */
public final class ModernProfileLoadMain {

  private ModernProfileLoadMain() { }

  public static void main(String[] args) throws InterruptedException {
    int threads = args.length > 0 ? Integer.parseInt(args[0]) : 16;
    PasswordHashingService service = BouncyCastleHashingServices.modern();
    AtomicInteger answered = new AtomicInteger();
    AtomicInteger shed = new AtomicInteger();
    AtomicInteger oom = new AtomicInteger();
    AtomicInteger other = new AtomicInteger();
    CountDownLatch start = new CountDownLatch(1);
    CountDownLatch done = new CountDownLatch(threads);
    for (int i = 0; i < threads; i++) {
      int n = i;
      Thread worker = new Thread(() -> {
        try {
          start.await();
          CredentialVerificationResult result =
              service.verifyAgainstNothing(("guess-" + n).toCharArray());
          if (result instanceof CredentialVerificationResult.Failed failed
              && failed.publicFailureType() == PublicFailureType.TEMPORARILY_UNAVAILABLE) {
            shed.incrementAndGet();
          } else {
            answered.incrementAndGet();
          }
        } catch (OutOfMemoryError e) {
          oom.incrementAndGet();
        } catch (Throwable t) {
          other.incrementAndGet();
        } finally {
          done.countDown();
        }
      });
      worker.start();
    }
    start.countDown();
    done.await();
    System.out.println("answered=" + answered.get() + " shed=" + shed.get()
        + " oom=" + oom.get() + " other=" + other.get());
    System.exit(oom.get() == 0 && other.get() == 0 ? 0 : 1);
  }
}
