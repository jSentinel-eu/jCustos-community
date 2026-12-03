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

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.UI;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.text.MessageFormat;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

/**
 * Looks up the texts of jCustos views in the application's Vaadin {@code I18NProvider} and
 * falls back to the English text the view showed before it was translatable.
 * <p>
 * The helper is meant for jCustos's own views - {@code LoginView}, the OIDC logout dialog -
 * and follows the pattern of {@code JCustosErrorHandler} in the starter: an application that
 * ships {@code vaadin-i18n/translations_de.properties} with a {@code jcustos.*} key sees that
 * text, and an application without a translation sees exactly what it saw before. The
 * translation is a miss, and the fallback is shown, when
 * <ul>
 *   <li>no {@code I18NProvider} is available (Vaadin answers {@code "!{key}!"}),</li>
 *   <li>no bundle exists for the locale (Vaadin's {@code DefaultI18NProvider} answers the
 *       key itself) or the bundle has no entry for the key (it answers
 *       {@code "!de: key"}),</li>
 *   <li>the provider answers {@code null} or a blank text, or</li>
 *   <li>the provider throws.</li>
 * </ul>
 * The locale is that of the component's {@link UI} when the component is attached, otherwise
 * the one {@link Component#getTranslation(String, Object...)} picks: the locale of the current
 * UI, else the provider's default, else the JVM default. Parameters are applied by the provider to a translation, and with
 * {@link MessageFormat} in English to the fallback; a fallback without parameters is returned as
 * it is.
 *
 * @since 00.84.20
 */
@ExperimentalJCustosApi
public final class VaadinTranslations {

  private VaadinTranslations() {
  }

  /**
   * The translation of {@code key} for the locale of {@code component}, or {@code fallback}
   * when there is none. Never throws for a missing or failing translation.
   *
   * @param component the component the text belongs to; its UI decides the locale
   * @param key       the translation key, for example {@code jcustos.login.title}
   * @param fallback  the English text shown without a translation; a {@link MessageFormat}
   *                  pattern when {@code params} are given
   * @param params    the parameters of the text, {@code {0}}, {@code {1}} and so on
   * @return the translated text, or the formatted fallback; never {@code null}
   */
  public static String tr(Component component, String key, String fallback, Object... params) {
    Objects.requireNonNull(component, "component");
    Objects.requireNonNull(key, "key");
    Objects.requireNonNull(fallback, "fallback");
    Object[] arguments = params == null ? new Object[0] : params;
    try {
      Optional<UI> ui = component.getUI();
      String translated = ui.isPresent()
          ? component.getTranslation(ui.get().getLocale(), key, arguments)
          : component.getTranslation(key, arguments);
      // a miss comes back as the key: "!{key}!", "!de: key" or "key"
      if (translated != null && !translated.isBlank() && !translated.contains(key)) {
        return translated;
      }
    } catch (RuntimeException translationFailure) {
      HasLogger.staticLogger().debug("The translation of {} failed ({}); the English text is shown",
          key, translationFailure.getClass().getName());
    }
    return arguments.length == 0
        ? fallback
        : new MessageFormat(fallback, Locale.ENGLISH).format(arguments);
  }
}
