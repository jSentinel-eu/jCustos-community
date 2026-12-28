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
package eu.jsentinel.jcustos.net.vaadin;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import jakarta.servlet.ServletContainerInitializer;
import jakarta.servlet.ServletContext;

import java.util.Set;

/**
 * Registers {@link VaadinAuditCorrelationRequestListener} with the servlet context (SC087,
 * CWE-488, CWE-778). Found through
 * {@code META-INF/services/jakarta.servlet.ServletContainerInitializer} of jCustos-vaadin, like
 * {@link SecurityHeadersInitializer}: a listener can be added only while the context starts, so
 * a {@code VaadinServiceInitListener} would come too late.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class VaadinAuditCorrelationInitializer implements ServletContainerInitializer {

  /** Public for {@code ServiceLoader}. */
  public VaadinAuditCorrelationInitializer() {
  }

  @Override
  public void onStartup(Set<Class<?>> classes, ServletContext context) {
    if (context == null) {
      return;
    }
    context.addListener(VaadinAuditCorrelationRequestListener.class);
  }
}
