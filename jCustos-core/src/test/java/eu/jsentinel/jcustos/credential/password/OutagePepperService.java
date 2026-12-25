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
package eu.jsentinel.jcustos.credential.password;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.credential.password.pepper.InMemoryPepperService;
import eu.jsentinel.jcustos.credential.password.pepper.PepperMacFailure;
import eu.jsentinel.jcustos.credential.password.pepper.PepperService;

import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A remote key holder (HSM, KMS, PKCS#11 token in store mode) in front of a real
 * {@link InMemoryPepperService}: it can go offline - answering
 * {@link PepperMacFailure#UNAVAILABLE} like {@code StoreKeys.mac}, or throwing like a KMS
 * client - it counts every tag and it can charge a round trip per tag (SC006).
 */
final class OutagePepperService implements PepperService {

  /** How the source behaves. */
  enum Mode {
    /** Computes every tag. */
    AVAILABLE,
    /** Answers {@link PepperMacFailure#UNAVAILABLE}, as a token in store mode does. */
    UNAVAILABLE,
    /** Throws, as a KMS client whose connection was lost does. */
    THROWING
  }

  private final PepperService keys;
  private final AtomicInteger macCalls = new AtomicInteger();
  private volatile Mode mode = Mode.AVAILABLE;
  private volatile Runnable roundTrip = () -> { };

  OutagePepperService(PepperService keys) {
    this.keys = keys;
  }

  OutagePepperService mode(Mode next) {
    this.mode = next;
    return this;
  }

  /** Runs on every tag before it is computed, e.g. a sleep or a step of a test clock. */
  OutagePepperService roundTrip(Runnable step) {
    this.roundTrip = step;
    return this;
  }

  int macCalls() {
    return macCalls.get();
  }

  void resetCalls() {
    macCalls.set(0);
  }

  @Override
  public Optional<String> activeKeyId() {
    return keys.activeKeyId();
  }

  @Override
  public boolean containsKey(String keyId) {
    return keys.containsKey(keyId);
  }

  @Override
  public Result<byte[], PepperMacFailure> mac(String keyId, byte[] input) {
    macCalls.incrementAndGet();
    roundTrip.run();
    return switch (mode) {
      case AVAILABLE -> keys.mac(keyId, input);
      case UNAVAILABLE -> Result.failure(PepperMacFailure.UNAVAILABLE);
      case THROWING -> throw new IllegalStateException("connection to the key holder lost");
    };
  }
}
