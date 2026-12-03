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
package eu.jsentinel.jcustos.i18n.vaadin;

import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.server.VaadinService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * F29 follow-up: without a Vaadin service there is no {@code I18NProvider}; Vaadin answers
 * {@code "!{key}!"} and {@link VaadinTranslations#tr} shows the fallback.
 */
@DisplayName("F29 follow-up - VaadinTranslations.tr without a Vaadin service")
class VaadinTranslationsTest {

  @Test
  @DisplayName("no I18NProvider: the fallback, formatted in English when it has parameters")
  void noProvider_givesTheFallback() {
    assertNull(VaadinService.getCurrent(), "this test runs outside a Vaadin service");
    Span detached = new Span();

    assertEquals("Sign In", VaadinTranslations.tr(detached, "jcustos.login.title", "Sign In"));
    assertEquals("1,234 attempts left",
        VaadinTranslations.tr(detached, "jcustos.test.count", "{0} attempts left", 1234));
  }
}
