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
package eu.jsentinel.jcustos.credential.webauthn.requirement;

import eu.jsentinel.jcustos.authentication.totp.TotpCredentialStore;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;
import eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass;
import eu.jsentinel.jcustos.credential.webauthn.policy.EffectiveSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.HeldSecondFactors;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorInventory;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorKind;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.util.Objects;
import java.util.Optional;

/**
 * {@link SecondFactorInventorySource} over a {@link WebAuthnCredentialStore} and, optionally, a
 * {@link TotpCredentialStore} (Architecture-WebAuthn 3.3, 6.4 of 00.86.00).
 *
 * <p>A key counts when it is active and matches the rule's key class ({@link #accepts}). The
 * TOTP credential counts when the account has one and the rule accepts TOTP after the password;
 * without a TOTP store it never counts.</p>
 *
 * <p>{@link #heldFactors} counts without the rule: every active key of the RP ID and the TOTP
 * credential when the account has one (00.87.00, SC001).</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class StoreSecondFactorInventorySource implements SecondFactorInventorySource {

  private final WebAuthnCredentialStore keys;
  private final String rpId;
  private final Optional<TotpCredentialStore> totp;

  /**
   * An inventory of the security keys only.
   *
   * @param keys the key store; non-null
   * @param rpId the RP ID whose keys count; non-null
   */
  public StoreSecondFactorInventorySource(WebAuthnCredentialStore keys, String rpId) {
    this(keys, rpId, Optional.empty());
  }

  /**
   * An inventory of the security keys and the TOTP credential.
   *
   * @param keys the key store; non-null
   * @param rpId the RP ID whose keys count; non-null
   * @param totp the TOTP store; non-null
   */
  public StoreSecondFactorInventorySource(WebAuthnCredentialStore keys, String rpId,
                                          TotpCredentialStore totp) {
    this(keys, rpId, Optional.of(Objects.requireNonNull(totp, "totp must not be null")));
  }

  private StoreSecondFactorInventorySource(WebAuthnCredentialStore keys, String rpId,
                                           Optional<TotpCredentialStore> totp) {
    this.keys = Objects.requireNonNull(keys, "keys must not be null");
    this.rpId = Objects.requireNonNull(rpId, "rpId must not be null");
    this.totp = totp;
  }

  @Override
  public SecondFactorInventory inventoryOf(TenantId tenant, SubjectId subject,
                                           EffectiveSecurityKeyRule rule) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(rule, "rule must not be null");
    int compliant = 0;
    for (WebAuthnCredentialRecord key : keys.listFor(tenant, subject, rpId)) {
      if (accepts(rule.acceptedKeys(), key)) {
        compliant++;
      }
    }
    boolean totpActive = rule.acceptsSecondFactor(SecondFactorKind.TOTP)
        && totp.map(store -> store.find(tenant, subject).isPresent()).orElse(false);
    return new SecondFactorInventory(compliant, totpActive);
  }

  /**
   * {@inheritDoc}
   *
   * <p>Counts every active key of the RP ID, whatever its key class, and the TOTP credential when
   * a TOTP store is configured and the account has one.</p>
   *
   * @since 00.87.00
   */
  @Override
  public HeldSecondFactors heldFactors(TenantId tenant, SubjectId subject) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    int usable = 0;
    for (WebAuthnCredentialRecord key : keys.listFor(tenant, subject, rpId)) {
      if (key.usable()) {
        usable++;
      }
    }
    boolean totpActive = totp.map(store -> store.find(tenant, subject).isPresent()).orElse(false);
    return new HeldSecondFactors(usable, totpActive);
  }

  /**
   * Whether a key counts for a key class (Architecture-WebAuthn 4.2, 6.4): it must be active;
   * {@link AcceptedKeyClass.DeviceBound} also demands BE = 0;
   * {@link AcceptedKeyClass.AttestedHardware} demands BE = 0, an AAGUID on the allow list and an
   * attestation chain to a trust anchor ({@link AttestationTrust#TRUSTED_ANCHOR} or
   * {@link AttestationTrust#METADATA_VERIFIED}). A key that no longer matches a tightened allow
   * list does not count.
   *
   * @param keyClass the key class of the rule; non-null
   * @param key      the key; non-null
   * @return {@code true} when the key counts
   */
  public static boolean accepts(AcceptedKeyClass keyClass, WebAuthnCredentialRecord key) {
    Objects.requireNonNull(keyClass, "keyClass must not be null");
    Objects.requireNonNull(key, "key must not be null");
    if (!key.usable()) {
      return false;
    }
    return switch (keyClass) {
      case AcceptedKeyClass.AnyAuthenticator ignored -> true;
      case AcceptedKeyClass.DeviceBound ignored -> key.deviceBound();
      case AcceptedKeyClass.AttestedHardware hardware -> key.deviceBound()
          && key.aaguid().map(hardware.aaguidAllowList()::contains).orElse(false)
          && (key.attestationTrust() == AttestationTrust.TRUSTED_ANCHOR
          || key.attestationTrust() == AttestationTrust.METADATA_VERIFIED);
    };
  }
}
