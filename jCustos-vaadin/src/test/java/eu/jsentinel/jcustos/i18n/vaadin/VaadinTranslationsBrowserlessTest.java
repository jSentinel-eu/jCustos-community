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

import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.component.html.Span;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * F29 follow-up: {@link VaadinTranslations#tr} against Vaadin's own {@code DefaultI18NProvider}
 * over the test bundles in {@code vaadin-i18n/}. Every way a translation can be missing ends in
 * the fallback; no mocking framework.
 */
@DisplayName("F29 follow-up - VaadinTranslations.tr: the translation, else the English fallback")
class VaadinTranslationsBrowserlessTest extends BrowserlessTest {

  @Test
  @DisplayName("a translation for the UI locale is returned, with its parameters applied")
  void translation_isReturnedWithParameters() {
    UI.getCurrent().setLocale(Locale.GERMAN);
    Span attached = attached();

    assertEquals("Anmelden", VaadinTranslations.tr(attached, "jcustos.login.title", "Sign In"));
    assertEquals("Hallo alice",
        VaadinTranslations.tr(attached, "jcustos.test.greeting", "Hello {0}", "alice"));
  }

  @Test
  @DisplayName("the locale of the component's UI decides, also for a component built before the change")
  void locale_followsTheUi() {
    Span attached = attached();

    UI.getCurrent().setLocale(Locale.FRENCH);
    assertEquals("Connexion", VaadinTranslations.tr(attached, "jcustos.login.title", "Sign In"));

    UI.getCurrent().setLocale(Locale.GERMAN);
    assertEquals("Anmelden", VaadinTranslations.tr(attached, "jcustos.login.title", "Sign In"));
  }

  @Test
  @DisplayName("a key the bundle lacks (\"!fr: key\") gives the fallback, formatted with the parameters")
  void missingKey_givesTheFallback() {
    UI.getCurrent().setLocale(Locale.FRENCH);
    Span attached = attached();

    assertEquals("Hello alice",
        VaadinTranslations.tr(attached, "jcustos.test.greeting", "Hello {0}", "alice"));
    assertEquals("Enter your password", VaadinTranslations.tr(attached,
        "jcustos.login.password.placeholder", "Enter your password"));
  }

  @Test
  @DisplayName("a blank translation is treated as missing")
  void blankTranslation_givesTheFallback() {
    UI.getCurrent().setLocale(Locale.GERMAN);

    assertEquals("Fallback", VaadinTranslations.tr(attached(), "jcustos.test.blank", "Fallback"));
  }

  @Test
  @DisplayName("a fallback without parameters is returned as it is, apostrophes included")
  void fallbackWithoutParameters_isNotFormatted() {
    UI.getCurrent().setLocale(Locale.ENGLISH);

    assertEquals("Don't panic", VaadinTranslations.tr(attached(), "jcustos.test.none", "Don't panic"));
  }

  @Test
  @DisplayName("a provider that throws gives the fallback; the failure does not reach the view")
  void failingTranslation_givesTheFallback() {
    UI.getCurrent().setLocale(Locale.GERMAN);
    FailingTranslationDiv failing = new FailingTranslationDiv();
    UI.getCurrent().add(failing);

    assertEquals("Sign In", VaadinTranslations.tr(failing, "jcustos.login.title", "Sign In"));
  }

  @Test
  @DisplayName("component, key and fallback are required")
  void arguments_areRequired() {
    Span attached = attached();
    assertThrows(NullPointerException.class, () -> VaadinTranslations.tr(null, "k", "f"));
    assertThrows(NullPointerException.class, () -> VaadinTranslations.tr(attached, null, "f"));
    assertThrows(NullPointerException.class, () -> VaadinTranslations.tr(attached, "k", null));
    assertEquals("f", VaadinTranslations.tr(attached, "k", "f", (Object[]) null),
        "null parameters are no parameters");
  }

  private static Span attached() {
    Span span = new Span();
    UI.getCurrent().add(span);
    return span;
  }

  /** A component whose translation lookup fails, as a broken I18NProvider makes it fail. */
  private static final class FailingTranslationDiv extends Div {
    @Override
    public String getTranslation(Locale locale, String key, Object... params) {
      throw new IllegalStateException("the provider is broken");
    }
  }
}
