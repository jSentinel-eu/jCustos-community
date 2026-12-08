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
package eu.jsentinel.jcustos.rest;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.propagation.TokenCredential;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import eu.jsentinel.jcustos.credential.propagation.rest.ThreadLocalTokenCredentialStore;

import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * SB61 (CWE-488, CWE-226): keeps the REST credential slot
 * ({@link ThreadLocalTokenCredentialStore}) from outliving a pass through a filter or a
 * guard.
 *
 * <p>A subject resolver may bind the validated token into the slot for outbound
 * propagation. When the caller then refuses the request, no handler and no
 * {@code RestTokenCredentialFilter} runs to clear it, and the token would stay on the
 * pooled worker thread for the next request. {@link #run(Runnable)} and
 * {@link #call(Supplier)} restore the slot to its state on entry when the work returns,
 * normally or exceptionally: what was bound during the work is gone, a credential an
 * enclosing {@code RestTokenCredentialFilter} bound before it is kept. Stores of other
 * types are not touched.
 *
 * <p>{@link RestAuthenticationFilter}, {@link RestAuthorizationFilter},
 * {@link RestJCustosVersionFilter} and {@link RestSessionRevocation#allow} run through this
 * scope. Code of its own that asks a {@link RestSubjectResolver} outside these filters - a
 * guard that resolves the subject once more, a background re-check of a long-lived stream -
 * wraps the call the same way:
 * <pre>{@code
 * Optional<JCustosSubject> subject =
 *     RestCredentialSlotScope.call(() -> resolver.resolveSubject(request));
 * }</pre>
 *
 * <p>Restoring the entry state carries over whatever the thread held on entry. A slot left
 * filled by code that ran earlier on the thread without a scope is therefore kept, not
 * emptied; the scope closes the defect only together with a scope around every such call.
 *
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public final class RestCredentialSlotScope {

  /** The REST credential slot; every instance shares the one per-thread slot. */
  private static final TokenCredentialStore SLOT = new ThreadLocalTokenCredentialStore();

  private RestCredentialSlotScope() {
  }

  /**
   * Runs {@code work} and restores the REST credential slot to its state on entry afterwards,
   * whatever the work throws.
   *
   * @param work the pass through the request; non-null
   * @since 00.84.30
   */
  public static void run(Runnable work) {
    Objects.requireNonNull(work, "work");
    call(() -> {
      work.run();
      return null;
    });
  }

  /**
   * {@link #run(Runnable)} for work with a result, such as a filter decision or a resolved
   * subject.
   *
   * @param work the pass through the request; non-null
   * @param <T>  the result type
   * @return what {@code work} returned
   * @since 00.84.30
   */
  public static <T> T call(Supplier<T> work) {
    Objects.requireNonNull(work, "work");
    Optional<TokenCredential> onEntry = SLOT.current();
    try {
      return work.get();
    } finally {
      if (onEntry.isPresent()) {
        SLOT.bind(onEntry.get());
      } else {
        SLOT.clear();
      }
    }
  }
}
