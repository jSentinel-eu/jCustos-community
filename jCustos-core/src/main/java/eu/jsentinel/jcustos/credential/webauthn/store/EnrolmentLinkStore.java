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
package eu.jsentinel.jcustos.credential.webauthn.store;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.TokenDigestService;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.IssueRefusal;
import eu.jsentinel.jcustos.credential.token.single.RedeemRefusal;
import eu.jsentinel.jcustos.credential.token.single.SelectorVerifierTokenFormat;
import eu.jsentinel.jcustos.credential.token.single.SiblingRule;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenService;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Predicate;

/**
 * The enrolment links of the security keys (Architecture 2.2, 3.5, 5.8, 8 of 00.86.00) on the
 * single-use core of ER07-B (open point 15): the {@code EnrolmentLinkStore} of the architecture.
 * The storage SPI is {@code SingleUseTokenStore<EnrolmentLinkRecord>}; this class fixes the
 * purpose {@link TokenPurpose#ENROLMENT_LINK}, the selector/verifier format and the sibling rule
 * {@link SiblingRule#RETIRE_ON_ISSUE_AND_CLAIM}:
 *
 * <ul>
 *   <li>Issuing a link for an account retires the account's open link, atomically; only the
 *       newest link works (CWE-640).</li>
 *   <li>Redeeming consumes the link once; it also retires any other open link of the account in
 *       the same step.</li>
 *   <li>A link of another tenant or another RP ID is refused; a refused redemption reaches the
 *       client as one generic failure (CWE-203), the {@link RedeemRefusal} is for the audit
 *       trail.</li>
 * </ul>
 *
 * <p>The record keeps the SHA-256 of the verifier (the selector/verifier format of ER07-B
 * concept 3.1), not a KDF hash as Architecture 3.5 sketched: the verifier is 256 random bits,
 * so a slow hash adds nothing against guessing, and the format is the one every single-use
 * token of jCustos shares.</p>
 *
 * <p>Audit and throttle are configured on the {@link SingleUseTokenService} the caller passes
 * to {@link #EnrolmentLinkStore(SingleUseTokenService)}; the administration (work package S6)
 * maps the outcomes to {@code EnrolmentLinkIssued}, {@code EnrolmentLinkRedeemed} and
 * {@code EnrolmentLinkRejected}.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class EnrolmentLinkStore {

  /** Default lifetime of a link after an administrative reset (open point 6: 24 hours). */
  public static final Duration DEFAULT_ADMIN_RESET_TTL = Duration.ofHours(24);
  /** Default lifetime of an emergency link (Architecture 8: 30 minutes). */
  public static final Duration DEFAULT_EMERGENCY_TTL = Duration.ofMinutes(30);

  private final SingleUseTokenService<EnrolmentLinkRecord> links;

  /**
   * @param links the single-use service of the links, for example from {@link #service}; its
   *              purpose must be {@link TokenPurpose#ENROLMENT_LINK} and its sibling rule
   *              {@link SiblingRule#RETIRE_ON_ISSUE_AND_CLAIM}; non-null
   * @throws IllegalArgumentException for a service of another purpose or rule
   */
  public EnrolmentLinkStore(SingleUseTokenService<EnrolmentLinkRecord> links) {
    this.links = Objects.requireNonNull(links, "links must not be null");
    if (!links.purpose().equals(TokenPurpose.ENROLMENT_LINK)
        || links.siblingRule() != SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM) {
      throw new IllegalArgumentException("an enrolment-link service has the purpose "
          + TokenPurpose.ENROLMENT_LINK.name() + " and the rule RETIRE_ON_ISSUE_AND_CLAIM");
    }
  }

  /**
   * The single-use service of the links over {@code store}, without audit and throttle.
   *
   * @param store   the storage; non-null
   * @param digests the selector/verifier generator; non-null
   * @param clock   the time source; non-null
   * @return the service
   */
  public static SingleUseTokenService<EnrolmentLinkRecord> service(
      SingleUseTokenStore<EnrolmentLinkRecord> store, TokenDigestService digests, Clock clock) {
    return new SingleUseTokenService<>(store, TokenPurpose.ENROLMENT_LINK,
        SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM,
        new SelectorVerifierTokenFormat(Objects.requireNonNull(digests, "digests must not be null")),
        clock);
  }

  /**
   * Links in memory, bounded like {@link InMemorySingleUseTokenStore#InMemorySingleUseTokenStore()}.
   *
   * @param clock the time source; non-null
   * @return the store
   */
  public static EnrolmentLinkStore inMemory(Clock clock) {
    return new EnrolmentLinkStore(service(new InMemorySingleUseTokenStore<>(),
        new TokenDigestService(), clock));
  }

  /**
   * Issues a link for an account and retires its open link.
   *
   * @param tenant   the account's tenant; non-null
   * @param subject  the account; non-null
   * @param rpId     the RP ID the link registers keys for; non-blank
   * @param reason   why the link is issued; non-null
   * @param issuedBy the administrator for {@link EnrolmentLinkPurpose#ADMIN_RESET}, empty for
   *                 {@link EnrolmentLinkPurpose#EMERGENCY}; non-null
   * @param ttl      the lifetime; strictly positive
   * @return the plain link token (exactly once) and the stored record, or why none was issued
   */
  public Result<SingleUseTokenService.IssuedToken<EnrolmentLinkRecord>, IssueRefusal> issue(
      TenantId tenant, SubjectId subject, String rpId, EnrolmentLinkPurpose reason,
      Optional<SubjectId> issuedBy, Duration ttl) {
    Objects.requireNonNull(reason, "reason must not be null");
    Objects.requireNonNull(issuedBy, "issuedBy must not be null");
    WebAuthnCredentialRecord.requireRpId(rpId);
    return links.issue(ownerOf(tenant, subject), ttl, null,
        material -> EnrolmentLinkRecord.of(material, reason, rpId, issuedBy));
  }

  /**
   * Redeems a presented link for {@code rpId}.
   *
   * @param tenant    the tenant the link is presented in; non-null
   * @param rpId      the RP ID of this instance; a link for another RP ID is refused with
   *                  {@link RedeemRefusal.CheckFailed} and stays open; non-null
   * @param presented the link token as presented; non-null; not destroyed here
   * @return the consumed record, or why the link was refused
   */
  public Result<EnrolmentLinkRecord, RedeemRefusal<EnrolmentLinkRecord>> redeem(
      TenantId tenant, String rpId, SecretValue presented) {
    Objects.requireNonNull(rpId, "rpId must not be null");
    return links.redeem(tenant, presented, rpIdMatches(rpId));
  }

  /**
   * Checks a presented link without redeeming it - for the page that shows the registration
   * form behind the link. It applies the same RP ID check as {@link #redeem}, so the page never
   * offers the form for a link that the redemption would refuse.
   *
   * @param tenant    the tenant the link is presented in; non-null
   * @param rpId      the RP ID of this instance; a link for another RP ID is refused with
   *                  {@link RedeemRefusal.CheckFailed}; non-null
   * @param presented the link token as presented; non-null; not destroyed here
   * @return the open record, or why the link would be refused
   */
  public Result<EnrolmentLinkRecord, RedeemRefusal<EnrolmentLinkRecord>> validate(
      TenantId tenant, String rpId, SecretValue presented) {
    Objects.requireNonNull(rpId, "rpId must not be null");
    Result<EnrolmentLinkRecord, RedeemRefusal<EnrolmentLinkRecord>> validated =
        links.validate(tenant, presented);
    if (validated.isFailure()) {
      return validated;
    }
    EnrolmentLinkRecord record = validated.getOrThrow();
    return rpIdMatches(rpId).test(record)
        ? validated
        : Result.failure(new RedeemRefusal.CheckFailed<>(record));
  }

  /**
   * Confirms that {@code redeemed} is the evidence of a redemption for {@code rpId}: the store
   * still holds the record unchanged as consumed, its lifetime has not run out, and it was
   * issued for {@code rpId}. The {@link eu.jsentinel.jcustos.credential.webauthn.WebAuthnCeremonyService}
   * checks this before it starts a registration of kind
   * {@link eu.jsentinel.jcustos.credential.webauthn.CeremonyKind#ENROLMENT}; a record built or
   * changed by the caller is not confirmed. A redeemed link therefore admits registrations until
   * its own expiry and no longer.
   *
   * @param redeemed the record {@link #redeem} returned; non-null
   * @param rpId     the RP ID of this instance; non-null
   * @return {@code true} when the record confirms the redemption; a store that throws
   *     propagates, and the caller fails closed
   */
  public boolean confirmsRedemption(EnrolmentLinkRecord redeemed, String rpId) {
    Objects.requireNonNull(redeemed, "redeemed must not be null");
    Objects.requireNonNull(rpId, "rpId must not be null");
    return rpIdMatches(rpId).test(redeemed) && links.confirmsRedeemed(redeemed);
  }

  private static Predicate<EnrolmentLinkRecord> rpIdMatches(String rpId) {
    return record -> record.rpId().equals(rpId);
  }

  /**
   * The account's open, unexpired links.
   *
   * @param tenant  the tenant; non-null
   * @param subject the account; non-null
   * @return the links, never {@code null}
   */
  public List<EnrolmentLinkRecord> openFor(TenantId tenant, SubjectId subject) {
    return links.openFor(ownerOf(tenant, subject));
  }

  /**
   * Withdraws the account's open links. The
   * {@link eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener} calls it
   * when it is built with {@code enrolmentLinks(...)} and the account is disabled or marked
   * compromised (SC045); a temporary lock keeps the links (decision SC045-D1). The
   * administrative reset withdraws the link of a reset that did not complete.
   *
   * @param tenant  the tenant; non-null
   * @param subject the account; non-null
   * @return the number of links retired
   */
  public int withdraw(TenantId tenant, SubjectId subject) {
    return links.retireOpen(ownerOf(tenant, subject));
  }

  /**
   * Removes the expired records of the underlying store.
   *
   * @return the number of records removed
   */
  public int purgeExpired() {
    return links.purgeExpired();
  }

  /**
   * The owner of an account's links.
   *
   * @param tenant  the tenant; non-null
   * @param subject the account; non-null
   * @return the owner: tenant and subject id
   */
  public static TokenOwner ownerOf(TenantId tenant, SubjectId subject) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    return new TokenOwner(tenant, subject.value());
  }
}
