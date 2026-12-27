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
package eu.jsentinel.jcustos.authorization.api;

import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.NoopLoginAttemptPolicy;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL173 (CWE-392): {@link JCustosContext#isLoginThrottlingDisabled()} judges a
 * {@code META-INF/services} registration by its type, so the diagnostics run can ask without
 * running the constructor of a registered policy. The class path is a real
 * {@link java.net.URLClassLoader} over a temporary directory; no mocking framework.
 */
@DisplayName("isLoginThrottlingDisabled() - judged by type, nothing instantiated (SL173)")
class LoginThrottlingDisabledLookupTest {

  @BeforeEach
  void resetCounter() {
    CountingPolicy.INSTANCES.set(0);
  }

  @Test
  @DisplayName("a registered Noop counts as disabled, without being instantiated")
  void registeredNoop_isDisabled(@TempDir Path root) {
    CountingServiceClassLoader loader = CountingServiceClassLoader.registering(root,
        LoginAttemptPolicy.class, NoopLoginAttemptPolicy.class);
    JCustosContext context = new JCustosContext();

    assertTrue(loader.run(context::isLoginThrottlingDisabled));
  }

  @Test
  @DisplayName("a registered throttling policy is not disabled, and its constructor never runs")
  void registeredPolicy_isNotInstantiated(@TempDir Path root) {
    CountingServiceClassLoader loader = CountingServiceClassLoader.registering(root,
        LoginAttemptPolicy.class, CountingPolicy.class);
    JCustosContext context = new JCustosContext();

    assertFalse(loader.run(context::isLoginThrottlingDisabled));
    assertEquals(0, CountingPolicy.INSTANCES.get(),
        "the lookup must not instantiate the registration (side-effect-free diagnostics)");
  }

  @Test
  @DisplayName("nothing registered is not disabled: the resolver default throttles")
  void nothingRegistered_isNotDisabled(@TempDir Path root) {
    CountingServiceClassLoader loader = CountingServiceClassLoader.registering(root,
        LoginAttemptPolicy.class);
    JCustosContext context = new JCustosContext();

    assertFalse(loader.run(context::isLoginThrottlingDisabled));
  }

  @Test
  @DisplayName("two registrations stay ambiguous, as before, and name both types")
  void twoRegistrations_areAmbiguous(@TempDir Path root) {
    CountingServiceClassLoader loader = CountingServiceClassLoader.registering(root,
        LoginAttemptPolicy.class, NoopLoginAttemptPolicy.class, CountingPolicy.class);
    JCustosContext context = new JCustosContext();

    IllegalStateException ambiguous = assertThrows(IllegalStateException.class,
        () -> loader.run(context::isLoginThrottlingDisabled));
    assertTrue(ambiguous.getMessage().contains(NoopLoginAttemptPolicy.class.getName())
        && ambiguous.getMessage().contains(CountingPolicy.class.getName()), ambiguous.getMessage());
    assertEquals(0, CountingPolicy.INSTANCES.get());
  }

  @Test
  @DisplayName("a policy set on the context wins over the registration")
  void setPolicy_winsOverTheRegistration(@TempDir Path root) {
    CountingServiceClassLoader loader = CountingServiceClassLoader.registering(root,
        LoginAttemptPolicy.class, NoopLoginAttemptPolicy.class);
    JCustosContext context = new JCustosContext();
    context.setLoginAttemptPolicy(new CountingPolicy());

    assertFalse(loader.run(context::isLoginThrottlingDisabled));
  }

  @Test
  @DisplayName("a provider() factory in a named module is recognised and judged by its instance")
  void providerFactoryInNamedModule_isRecognised() {
    // java.base is a named module, and SelectorProvider declares public static provider()
    assertTrue(JCustosContext.isProviderFactory(java.nio.channels.spi.SelectorProvider.class),
        "the type of such a registration says nothing about the instance its factory returns");
    assertFalse(JCustosContext.isProviderFactory(NoopLoginAttemptPolicy.class),
        "a class-path implementation is judged by its type");
    assertFalse(JCustosContext.isProviderFactory(ClassPathFactoryPolicy.class),
        "ServiceLoader ignores provider() outside a named module and runs the constructor");
    assertFalse(JCustosContext.isProviderFactory(String.class),
        "a named-module type without provider() is judged by its type");
  }

  /** On the class path {@link java.util.ServiceLoader} uses the constructor, not provider(). */
  public static final class ClassPathFactoryPolicy {
    public static LoginAttemptPolicy provider() {
      return new NoopLoginAttemptPolicy();
    }
  }

  /** A throttling policy whose constructor leaves a trace. */
  public static final class CountingPolicy implements LoginAttemptPolicy {

    static final AtomicInteger INSTANCES = new AtomicInteger();

    public CountingPolicy() {
      INSTANCES.incrementAndGet();
    }

    @Override
    public LoginAttemptDecision beforeAttempt(LoginAttemptContext context) {
      return LoginAttemptDecision.allowed();
    }

    @Override
    public void recordSuccess(LoginAttemptContext context) {
    }

    @Override
    public void recordFailure(LoginAttemptContext context) {
    }
  }
}
