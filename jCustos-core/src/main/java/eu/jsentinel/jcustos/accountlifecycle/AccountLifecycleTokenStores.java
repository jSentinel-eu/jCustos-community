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
package eu.jsentinel.jcustos.accountlifecycle;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.token.single.BasicSingleUseToken;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;

import java.util.Objects;

/**
 * Puts the token stores of the account lifecycle that 00.86.00 replaces onto the single-use
 * token core (ER07-B).
 *
 * <p>{@link PasswordResetService} and {@link EmailVerificationService} keep their links in a
 * {@link SingleUseTokenStore} since 00.86.00 - for example an
 * {@link eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore}. Their
 * constructors that still take a {@link PasswordResetTokenStore} or an
 * {@link EmailVerificationTokenStore} reach it through these adapters, so an application's own
 * store keeps working. The adapters are only as good as the old interfaces: a displaced link is
 * deleted rather than retired and is therefore refused as unknown, not as displaced; issuing is
 * atomic only when the store implements {@code replaceForSubject} itself (the adapter reports a
 * store that keeps the default once with the diagnostic {@value #NOT_ATOMIC_CODE}); and the
 * redemption is the claim followed by the removal of the siblings, as before 00.86.00.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@SuppressWarnings("deprecation")
public final class AccountLifecycleTokenStores {

  /** Diagnostic code of an old store that keeps the non-atomic default of replaceForSubject. */
  public static final String NOT_ATOMIC_CODE = LegacySubjectTokenStoreAdapter.NOT_ATOMIC_CODE;

  private AccountLifecycleTokenStores() {
  }

  /**
   * The single-use view of a password-reset token store, for the purpose
   * {@link eu.jsentinel.jcustos.credential.token.single.TokenPurpose#PASSWORD_RESET_SUBJECT}.
   *
   * @param store the old store; non-null
   * @return the view
   */
  public static SingleUseTokenStore<BasicSingleUseToken> asSingleUse(
      PasswordResetTokenStore store) {
    return new LegacySubjectTokenStoreAdapter.PasswordReset(
        Objects.requireNonNull(store, "store must not be null"));
  }

  /**
   * The single-use view of an e-mail verification token store, for the purpose
   * {@link eu.jsentinel.jcustos.credential.token.single.TokenPurpose#EMAIL_VERIFICATION}.
   *
   * @param store the old store; non-null
   * @return the view
   */
  public static SingleUseTokenStore<EmailVerificationToken> asSingleUse(
      EmailVerificationTokenStore store) {
    return new LegacySubjectTokenStoreAdapter.EmailVerification(
        Objects.requireNonNull(store, "store must not be null"));
  }

  /**
   * Whether issuing over {@code store} is atomic: {@code true} when the store implements
   * {@link PasswordResetTokenStore#replaceForSubject} itself.
   *
   * @param store the store; non-null
   * @return whether issuing does not fall back to the non-atomic default
   */
  public static boolean isAtomic(PasswordResetTokenStore store) {
    return LegacySubjectTokenStoreAdapter.overridesReplaceForSubject(
        Objects.requireNonNull(store, "store must not be null"), PasswordResetTokenRecord.class);
  }

  /**
   * Whether issuing over {@code store} is atomic: {@code true} when the store implements
   * {@link EmailVerificationTokenStore#replaceForSubject} itself.
   *
   * @param store the store; non-null
   * @return whether issuing does not fall back to the non-atomic default
   */
  public static boolean isAtomic(EmailVerificationTokenStore store) {
    return LegacySubjectTokenStoreAdapter.overridesReplaceForSubject(
        Objects.requireNonNull(store, "store must not be null"),
        EmailVerificationTokenRecord.class);
  }
}
