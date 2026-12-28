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
package eu.jsentinel.jcustos.oauth2.http;

import eu.jsentinel.jcustos.jwt.api.JwtSigner;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.ServiceConfigurationError;
import java.util.ServiceLoader;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Resolves the {@link JwtSigner} SPI via {@link ServiceLoader} (V00.77) so the
 * form-{@code POST} signs a {@code private_key_jwt} assertion without ever
 * importing a JOSE library — the Nimbus-backed signer lives in
 * {@code jCustos-jwt}. Moved from {@code jCustos-oauth2} to {@code jCustos-core} in
 * 00.84.00 together with {@link OAuth2FormPost}.
 *
 * <p><strong>Exactly one provider, chosen explicitly (SC076, CWE-427, since 00.87.00).</strong>
 * The signer receives the client's private key, so it is never chosen by class-path order:
 * <ul>
 *   <li>The candidates are collected without instantiating them, from the thread context class
 *       loader and, when that sees none, from the class loader of {@link JwtSigner} itself; the
 *       same class seen through two loaders counts once.</li>
 *   <li>Exactly one candidate: it is instantiated, remembered and returned.</li>
 *   <li>None: {@value #NO_SIGNER_CODE}. More than one: {@value #AMBIGUOUS_CODE} naming every
 *       candidate - the key is handed to none of them and no request is sent. A registration
 *       that cannot be loaded: {@value #UNLOADABLE_CODE} naming the entry.</li>
 *   <li>Only a positive result is remembered. A failure is raised again on the next call
 *       only if its cause persists, so a first call on a thread whose context class loader does
 *       not see {@code jCustos-jwt} no longer disables {@code private_key_jwt} until restart.</li>
 * </ul>
 * Up to 00.86.00 the first provider found was memoised for the life of the class loader -
 * including the absence of one.
 */
final class JwtSigners {

  /** No {@link JwtSigner} provider is visible. */
  static final String NO_SIGNER_CODE = "oauth2/no-jwt-signer";
  /** SC076: more than one {@link JwtSigner} provider is visible. */
  static final String AMBIGUOUS_CODE = "oauth2/jwt-signer-ambiguous";
  /** SC076: a {@link JwtSigner} registration cannot be loaded or instantiated. */
  static final String UNLOADABLE_CODE = "oauth2/jwt-signer-unloadable";

  private static final AtomicReference<JwtSigner> RESOLVED = new AtomicReference<>();

  private JwtSigners() {
    throw new AssertionError("no instances");
  }

  /**
   * @return the one registered {@link JwtSigner}
   * @throws IllegalStateException {@value #NO_SIGNER_CODE} if no provider is visible (add the
   *                               {@code jCustos-jwt} module, or call from a thread whose context
   *                               class loader sees it), {@value #AMBIGUOUS_CODE} if more than
   *                               one is, {@value #UNLOADABLE_CODE} if a registration cannot be
   *                               loaded
   */
  public static JwtSigner require() {
    JwtSigner known = RESOLVED.get();
    if (known != null) {
      return known;
    }
    Map<String, ServiceLoader.Provider<JwtSigner>> candidates =
        candidates(ServiceLoader.load(JwtSigner.class));
    if (candidates.isEmpty()) {
      candidates = candidates(ServiceLoader.load(JwtSigner.class, JwtSigner.class.getClassLoader()));
    }
    if (candidates.isEmpty()) {
      throw new IllegalStateException(NO_SIGNER_CODE
          + ": private_key_jwt requires a JwtSigner provider — add the jCustos-jwt module to "
          + "the classpath, or call from a thread whose context class loader can see it");
    }
    if (candidates.size() > 1) {
      throw new IllegalStateException(AMBIGUOUS_CODE + ": " + candidates.size()
          + " JwtSigner providers are visible (" + String.join(", ", candidates.keySet())
          + "). Register exactly one implementation to avoid classpath-order dependent "
          + "security behavior.");
    }
    Map.Entry<String, ServiceLoader.Provider<JwtSigner>> only =
        candidates.entrySet().iterator().next();
    JwtSigner signer;
    try {
      signer = only.getValue().get();
    } catch (ServiceConfigurationError e) {
      throw unloadable(only.getKey(), e);
    }
    return RESOLVED.compareAndSet(null, signer) ? signer : RESOLVED.get();
  }

  /** The visible providers by class name, in discovery order, none of them instantiated. */
  private static Map<String, ServiceLoader.Provider<JwtSigner>> candidates(
      ServiceLoader<JwtSigner> loader) {
    Map<String, ServiceLoader.Provider<JwtSigner>> byName = new LinkedHashMap<>();
    List<ServiceLoader.Provider<JwtSigner>> providers = new ArrayList<>();
    try {
      loader.stream().forEach(providers::add);
    } catch (ServiceConfigurationError e) {
      throw unloadable(entryOf(e), e);
    }
    for (ServiceLoader.Provider<JwtSigner> provider : providers) {
      String name;
      try {
        name = provider.type().getName();
      } catch (ServiceConfigurationError e) {
        throw unloadable(entryOf(e), e);
      }
      byName.putIfAbsent(name, provider);
    }
    return byName;
  }

  private static IllegalStateException unloadable(String entry, ServiceConfigurationError cause) {
    return new IllegalStateException(UNLOADABLE_CODE + ": the JwtSigner registration " + entry
        + " cannot be loaded; fix or remove it in META-INF/services/" + JwtSigner.class.getName(),
        cause);
  }

  /** The service-loader message names the broken entry ("Provider x.Y not found"). */
  private static String entryOf(ServiceConfigurationError e) {
    String message = e.getMessage();
    return message == null ? "(unnamed)" : "(" + message + ")";
  }
}
