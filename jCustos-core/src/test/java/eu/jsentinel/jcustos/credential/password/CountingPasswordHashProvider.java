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

import eu.jsentinel.jcustos.credential.input.PasswordInputViolation;
import eu.jsentinel.jcustos.credential.password.dummy.DefaultDummyVerificationService;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashEnvelope;
import eu.jsentinel.jcustos.credential.password.limiter.KdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterValidator;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2PasswordHashProvider;
import eu.jsentinel.jcustos.credential.password.pepper.NoOpPepperService;
import eu.jsentinel.jcustos.credential.password.pepper.PepperReference;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashValidator;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashParameterValidatorRegistry;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.provider.PasswordHashProvider;
import eu.jsentinel.jcustos.credential.password.provider.PasswordHashProviderRegistry;
import eu.jsentinel.jcustos.credential.password.provider.PasswordNotRepresentableException;
import eu.jsentinel.jcustos.credential.password.provider.ResourceEstimate;
import eu.jsentinel.jcustos.credential.password.rehash.RehashDecisionEngine;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Test provider for SL032 and SL045: the real JDK PBKDF2 provider under its own
 * identifiers, counting every derivation and refusing passwords that contain
 * {@link #REFUSED_CHARACTER} - in {@code hash} always, in {@code inputViolation}
 * only when built with {@code reportsInAdvance}. No mock library; the KDF is the
 * real one, at low test cost.
 */
public final class CountingPasswordHashProvider implements PasswordHashProvider {

  /** A password containing this character is one the provider cannot hash. */
  public static final char REFUSED_CHARACTER = '#';

  private final Pbkdf2PasswordHashProvider delegate = new Pbkdf2PasswordHashProvider();
  private final boolean reportsInAdvance;
  private final AtomicInteger derivations = new AtomicInteger();
  private final List<String> verifiedCandidates = Collections.synchronizedList(new ArrayList<>());

  public CountingPasswordHashProvider(boolean reportsInAdvance) {
    this.reportsInAdvance = reportsInAdvance;
  }

  /** Derivations since construction or the last {@link #reset()}. */
  public int derivations() {
    return derivations.get();
  }

  /** The candidates handed to {@code verify}, in order - synthetic test passwords only. */
  public List<String> verifiedCandidates() {
    return List.copyOf(verifiedCandidates);
  }

  public void reset() {
    derivations.set(0);
    verifiedCandidates.clear();
  }

  @Override
  public String providerId() {
    return delegate.providerId();
  }

  @Override
  public String algorithm() {
    return delegate.algorithm();
  }

  /** CPU micros this provider reports per derivation, so that a doubled weight shows. */
  public static final long ESTIMATED_CPU_MICROS = 1_000L;

  @Override
  public ResourceEstimate resourceEstimate(Map<String, String> parameters) {
    return new ResourceEstimate(ESTIMATED_CPU_MICROS, 4_096L);
  }

  @Override
  public Optional<PasswordInputViolation> inputViolation(char[] password) {
    return reportsInAdvance && refused(password)
        ? Optional.of(PasswordInputViolation.CONTAINS_CONTROL_CHARACTER)
        : Optional.empty();
  }

  @Override
  public PasswordHashResult hash(char[] password, PasswordHashPolicy policy,
                                 Optional<PepperReference> pepper) {
    if (refused(password)) {
      throw new RefusedPasswordException();
    }
    derivations.incrementAndGet();
    return delegate.hash(password, policy, pepper);
  }

  @Override
  public ProviderVerificationResult verify(char[] password, PasswordHashEnvelope envelope,
                                           Optional<PepperReference> pepper) {
    derivations.incrementAndGet();
    verifiedCandidates.add(new String(password));
    return delegate.verify(password, envelope, pepper);
  }

  private static boolean refused(char[] password) {
    for (char c : password) {
      if (c == REFUSED_CHARACTER) {
        return true;
      }
    }
    return false;
  }

  /** The refusal of {@code hash}, a subtype of the common supertype (SL032). */
  public static final class RefusedPasswordException extends PasswordNotRepresentableException {
    public RefusedPasswordException() {
      super("the test provider cannot hash this password",
          PasswordInputViolation.CONTAINS_CONTROL_CHARACTER);
    }
  }

  /** PBKDF2 at test cost, preferring this provider's identifiers. */
  public static PasswordHashPolicy fastPolicy() {
    Map<String, String> defaults = new LinkedHashMap<>();
    defaults.put(Pbkdf2ParameterNames.ITERATIONS, "1000");
    defaults.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    Map<String, String> min = new LinkedHashMap<>(defaults);
    min.put(Pbkdf2ParameterNames.SALT_LENGTH, "16");
    Map<String, String> max = new LinkedHashMap<>();
    max.put(Pbkdf2ParameterNames.ITERATIONS, "2000");
    max.put(Pbkdf2ParameterNames.KEY_LENGTH, "64");
    max.put(Pbkdf2ParameterNames.SALT_LENGTH, "64");
    return DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
        .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
        .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, defaults)
        .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, min)
        .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, max)
        .build();
  }

  /**
   * A full pipeline over this provider with {@code limiter} and no time floor;
   * the counter is reset after the dummy service derived its cached hash.
   */
  public DefaultPasswordHashingService pipeline(KdfExecutionLimiter limiter) {
    PasswordHashPolicy policy = fastPolicy();
    PasswordHashProviderRegistry registry = new PasswordHashProviderRegistry(List.of(this));
    DefaultPasswordHashingService service = new DefaultPasswordHashingService(
        PasswordHashCodec.DEFAULT,
        new DefaultPasswordHashValidator(new PasswordHashParameterValidatorRegistry(
            List.of(new Pbkdf2ParameterValidator()))),
        registry, NoOpPepperService.INSTANCE, policy, new RehashDecisionEngine(), limiter,
        new DefaultDummyVerificationService(registry, policy, PasswordHashCodec.DEFAULT),
        VerificationCostFloor.of(Duration.ZERO));
    reset();
    return service;
  }
}
