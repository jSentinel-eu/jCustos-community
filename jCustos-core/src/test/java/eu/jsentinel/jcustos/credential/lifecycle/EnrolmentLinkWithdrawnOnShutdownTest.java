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
package eu.jsentinel.jcustos.credential.lifecycle;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener;
import eu.jsentinel.jcustos.credential.emergency.EmergencyPolicyOverride;
import eu.jsentinel.jcustos.credential.emergency.MassCredentialStatusChange;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.token.TokenDigestService;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Duration;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC045 (CWE-613, CWE-640): an enrolment link of a security-key reset does not survive the
 * shutdown of its account. {@link RevokingCredentialChangeListener.Builder#enrolmentLinks}
 * withdraws the open links after {@code DISABLED} and {@code COMPROMISED} - through
 * {@link CredentialLifecycleService} and {@link MassCredentialStatusChange} alike - so that a
 * link sent before the shutdown no longer registers a key once the account is reactivated.
 * {@code LOCKED} and the other changes keep the link (decision SC045-D1). Real stores and
 * services; the failing store is a JDK dynamic proxy over the real one. No mocks.
 */
@DisplayName("SC045: an enrolment link does not survive the shutdown of its account")
class EnrolmentLinkWithdrawnOnShutdownTest {

  static final String RP_ID = "login.example.org";
  static final String ALICE = "alice";
  static final String BOB = "bob";

  final CredentialTestKit kit = new CredentialTestKit();
  final InMemorySingleUseTokenStore<EnrolmentLinkRecord> linkStore =
      new InMemorySingleUseTokenStore<>();
  final EnrolmentLinkStore links = linksOver(linkStore);
  final InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();

  EnrolmentLinkWithdrawnOnShutdownTest() {
    kit.register(ALICE, "alices password", CredentialStatus.ACTIVE);
    kit.register(BOB, "bobs password", CredentialStatus.ACTIVE);
  }

  EnrolmentLinkStore linksOver(SingleUseTokenStore<EnrolmentLinkRecord> store) {
    return new EnrolmentLinkStore(EnrolmentLinkStore.service(store, new TokenDigestService(),
        kit.clock));
  }

  SecretValue issueFor(String username) {
    return links.issue(TenantId.DEFAULT, SubjectId.of(username), RP_ID,
        EnrolmentLinkPurpose.ADMIN_RESET, Optional.of(SubjectId.of("admin")),
        Duration.ofHours(24)).getOrThrow().token();
  }

  RevokingCredentialChangeListener listener(EnrolmentLinkStore withdrawing) {
    return RevokingCredentialChangeListener.builder().versionStore(versions)
        .enrolmentLinks(withdrawing).failClosed().build();
  }

  CredentialLifecycleService lifecycle(EnrolmentLinkStore withdrawing) {
    return new CredentialLifecycleService(kit.credentials, kit.audit, kit.clock)
        .withCredentialChangeListener(listener(withdrawing));
  }

  boolean redeemable(SecretValue token) {
    return links.redeem(TenantId.DEFAULT, RP_ID, token).isSuccess();
  }

  @Test
  @DisplayName("ACTIVE -> DISABLED -> ACTIVE: the link sent before is withdrawn and refused")
  void disableAndReactivate_withdrawsTheLink() {
    SecretValue token = issueFor(ALICE);
    CredentialLifecycleService service = lifecycle(links);
    assertTrue(listener(links).withdrawsEnrolmentLinks());

    service.transition(ALICE, CredentialStatus.ACTIVE, CredentialStatus.DISABLED, "test");
    assertTrue(links.openFor(TenantId.DEFAULT, SubjectId.of(ALICE)).isEmpty(),
        "the link is withdrawn at the shutdown");
    service.transition(ALICE, CredentialStatus.DISABLED, CredentialStatus.ACTIVE, "test");

    assertFalse(redeemable(token), "the reactivated account cannot register with the old link");
  }

  @Test
  @DisplayName("COMPROMISED withdraws the link of the account, not bob's")
  void compromised_withdrawsOnlyTheAccountsLink() {
    issueFor(ALICE);
    SecretValue bobs = issueFor(BOB);

    lifecycle(links).transition(ALICE, CredentialStatus.ACTIVE, CredentialStatus.COMPROMISED,
        "test");

    assertTrue(links.openFor(TenantId.DEFAULT, SubjectId.of(ALICE)).isEmpty());
    assertEquals(1, links.openFor(TenantId.DEFAULT, SubjectId.of(BOB)).size());
    assertTrue(redeemable(bobs), "bob's link still works");
  }

  @Test
  @DisplayName("MassCredentialStatusChange withdraws the links of every account it shuts down")
  void massChange_withdrawsEveryLink() {
    SecretValue alices = issueFor(ALICE);
    SecretValue bobs = issueFor(BOB);
    MassCredentialStatusChange mass = new MassCredentialStatusChange(kit.credentials, kit.audit,
        kit.clock).withCredentialChangeListener(listener(links));

    MassCredentialStatusChange.Report report = mass.forceAllToStatus(List.of(ALICE, BOB),
        CredentialStatus.COMPROMISED, new EmergencyPolicyOverride("INC-SC045",
            EmergencyPolicyOverride.Reason.OTHER, CredentialTestKit.T0.minusSeconds(60),
            CredentialTestKit.T0.plusSeconds(3600), "operator"));

    assertEquals(2, report.changed());
    assertEquals(0, report.revocationFailures());
    assertFalse(redeemable(alices));
    assertFalse(redeemable(bobs));
  }

  @Test
  @DisplayName("the subject resolver names the account whose link is withdrawn")
  void subjectResolver_isHonoured() {
    links.issue(TenantId.DEFAULT, SubjectId.of("uid-alice"), RP_ID,
        EnrolmentLinkPurpose.ADMIN_RESET, Optional.of(SubjectId.of("admin")),
        Duration.ofHours(24)).getOrThrow();
    new CredentialLifecycleService(kit.credentials, kit.audit, kit.clock)
        .withCredentialChangeListener(RevokingCredentialChangeListener.builder()
            .versionStore(versions).enrolmentLinks(links)
            .subjectResolver(username -> SubjectId.of("uid-" + username)).failClosed().build())
        .transition(ALICE, CredentialStatus.ACTIVE, CredentialStatus.DISABLED, "test");

    assertTrue(links.openFor(TenantId.DEFAULT, SubjectId.of("uid-alice")).isEmpty());
  }

  @ParameterizedTest
  @EnumSource(value = CredentialChangeListener.Cause.class,
      names = {"ACCOUNT_DISABLED", "ACCOUNT_COMPROMISED"}, mode = EnumSource.Mode.EXCLUDE)
  @DisplayName("SC045-D1: the other causes keep the link - LOCKED included, as for reset links")
  void otherCauses_keepTheLink(CredentialChangeListener.Cause cause) {
    SecretValue token = issueFor(ALICE);

    listener(links).credentialChanged(ALICE, cause, CredentialTestKit.T0);

    assertEquals(1, links.openFor(TenantId.DEFAULT, SubjectId.of(ALICE)).size(), cause.name());
    assertTrue(redeemable(token));
  }

  @Test
  @DisplayName("LOCKED and MUST_CHANGE through the lifecycle service keep the link")
  void lockAndMustChange_keepTheLink() {
    issueFor(ALICE);
    CredentialLifecycleService service = lifecycle(links);
    service.transition(ALICE, CredentialStatus.ACTIVE, CredentialStatus.LOCKED, "test");
    service.transition(ALICE, CredentialStatus.LOCKED, CredentialStatus.ACTIVE, "test");
    service.transition(ALICE, CredentialStatus.ACTIVE, CredentialStatus.MUST_CHANGE, "test");
    assertEquals(1, links.openFor(TenantId.DEFAULT, SubjectId.of(ALICE)).size());
  }

  @Test
  @DisplayName("fail-closed: a link store that fails is reported with the step name")
  @SuppressWarnings("unchecked")
  void failClosed_reportsAFailingLinkStore() {
    SingleUseTokenStore<EnrolmentLinkRecord> broken =
        (SingleUseTokenStore<EnrolmentLinkRecord>) Proxy.newProxyInstance(
            SingleUseTokenStore.class.getClassLoader(), new Class<?>[]{SingleUseTokenStore.class},
            (proxy, method, args) -> {
              if (method.getName().equals("retireOpen")) {
                throw new IllegalStateException("link store down");
              }
              try {
                return method.invoke(linkStore, args);
              } catch (InvocationTargetException e) {
                throw e.getCause();
              }
            });
    RevokingCredentialChangeListener failing = listener(linksOver(broken));

    IllegalStateException reported = assertThrows(IllegalStateException.class,
        () -> failing.credentialChanged(ALICE, CredentialChangeListener.Cause.ACCOUNT_DISABLED,
            CredentialTestKit.T0));
    assertTrue(reported.getMessage().contains("enrolment-links"), reported.getMessage());
  }
}
