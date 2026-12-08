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
package eu.jsentinel.jcustos.authorization.impl.failclosed;

import com.vaadin.flow.component.Component;
import com.vaadin.flow.server.startup.NavigationTargetFilter;

import java.io.Serial;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Keeps the error-view fixtures of one test out of every other Browserless test.
 * <p>
 * A Browserless test without {@code @ViewPackages} scans the whole test classpath and
 * registers every {@code HasErrorParameter} it finds. Vaadin allows one error view per
 * exception type, and an application error view for {@link SecurityException} replaces the
 * built-in {@code InternalServerError} those tests expect. An error view marked
 * {@link Scoped} is therefore admitted only while a test has {@linkplain #enable enabled} it.
 * <p>
 * Registered as a Vaadin {@link NavigationTargetFilter} through
 * {@code META-INF/services} of the test resources; the route registry loads it when it is
 * created, so {@link #enable} has to run before the Browserless environment is set up.
 */
public final class ScopedErrorViewFilter implements NavigationTargetFilter {

  @Serial
  private static final long serialVersionUID = 1L;

  private static final Set<Class<?>> ENABLED = ConcurrentHashMap.newKeySet();

  /** Marks an error view that is registered only while a test enables it. */
  @Retention(RetentionPolicy.RUNTIME)
  @Target(ElementType.TYPE)
  public @interface Scoped {
  }

  /** ServiceLoader requires a public no-arg constructor. */
  public ScopedErrorViewFilter() {
  }

  /**
   * Admits the given error views for the next route registry that is set up.
   *
   * @param errorViews the error views of the calling test
   */
  public static void enable(Class<?>... errorViews) {
    ENABLED.addAll(Set.of(errorViews));
  }

  /** Withdraws every admitted error view. */
  public static void reset() {
    ENABLED.clear();
  }

  @Override
  public boolean testNavigationTarget(Class<? extends Component> navigationTarget) {
    return true;
  }

  @Override
  public boolean testErrorNavigationTarget(Class<?> errorNavigationTarget) {
    return !errorNavigationTarget.isAnnotationPresent(Scoped.class)
        || ENABLED.contains(errorNavigationTarget);
  }
}
