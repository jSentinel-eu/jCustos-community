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
package eu.jsentinel.jcustos.webauthn.vaadin;

import com.svenruppert.functional.result.Result;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.internal.PendingJavaScriptInvocation;
import com.webauthn4j.data.attestation.authenticator.AAGUID;
import com.webauthn4j.test.authenticator.webauthn.PackedAuthenticator;
import eu.jsentinel.jcustos.authorization.api.roles.InMemoryRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.NoopRoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyOptions;
import eu.jsentinel.jcustos.credential.webauthn.RegistrationRequest;
import eu.jsentinel.jcustos.credential.webauthn.policy.RoleSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.requirement.StoreSecondFactorInventorySource;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemorySecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemoryWebAuthnCredentialStore;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.webauthn.DefaultWebAuthnCeremonyService;
import eu.jsentinel.jcustos.webauthn.SecurityKeyRules;
import eu.jsentinel.jcustos.webauthn.WebAuthnConfiguration;
import tools.jackson.databind.node.JsonNodeFactory;

import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * The real WebAuthn wiring of the browserless tests: {@link DefaultWebAuthnCeremonyService} -
 * the operational entry point - over the in-memory stores of the core, the security-key policy
 * of the tests and the sign-in path policies. Keys are registered with emulated authenticators
 * of webauthn4j-test.
 *
 * <p>{@link #bridgeCall()} takes the pending JavaScript call of the {@link WebAuthnBridge} from
 * the UI, as Vaadin would send it to the browser; {@link #answer} completes it with what the
 * JavaScript module answers. The answer therefore runs through the bridge's production
 * callback, not through a test shortcut. No mocks.
 *
 * <p>Policy: {@link #EDITOR} needs a second factor after the password (security key or TOTP,
 * any authenticator, no passwordless sign-in); accounts without a role fall back to the
 * optional rule (second factor or passwordless).
 */
final class SecurityKeyFixture {

  static final String RP_ID = "example.com";
  static final String ORIGIN = "https://example.com";
  static final String PASSWORD = "correct horse battery";
  static final UUID MODEL = UUID.fromString("6a1b2c3d-0000-4000-8000-00000000c0de");
  static final RoleName EDITOR = new RoleName("EDITOR");

  final InMemoryWebAuthnCredentialStore credentials = new InMemoryWebAuthnCredentialStore();
  final InMemorySecurityKeyAccountStateStore accounts = new InMemorySecurityKeyAccountStateStore();
  final InMemoryRoleAssignmentStore roles = new InMemoryRoleAssignmentStore();
  final SecurityKeyPolicyEvaluator evaluator = SecurityKeyPolicyEvaluator.of(
      SecurityKeyPolicy.of(List.of(RoleSecurityKeyRule.requiredSecondFactor(EDITOR))));
  final WebAuthnConfiguration configuration =
      WebAuthnConfiguration.builder(RP_ID, "Example").origin(ORIGIN).build();
  final SignInPathPolicies paths;
  final DefaultWebAuthnCeremonyService service;
  final SecurityKeyCeremonies ceremonies;

  SecurityKeyFixture() {
    this(SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy()).build());
  }

  SecurityKeyFixture(SignInPathPolicies paths) {
    this(paths, ORIGIN);
  }

  /**
   * RF10: ceremonies built with {@code ceremoniesOrigin} instead of {@link #ORIGIN}, against the
   * configuration of {@link #ORIGIN}; the emulated browsers still report {@link #ORIGIN}.
   */
  SecurityKeyFixture(String ceremoniesOrigin) {
    this(SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy()).build(), ceremoniesOrigin);
  }

  private SecurityKeyFixture(SignInPathPolicies paths, String ceremoniesOrigin) {
    this.paths = paths;
    this.service = DefaultWebAuthnCeremonyService.builder(configuration, credentials, accounts,
            rules())
        .signInPaths(paths)
        .build();
    this.ceremonies = SecurityKeyCeremonies.of(service, ceremoniesOrigin);
  }

  SecurityKeyRules rules() {
    return SecurityKeyRules.of(evaluator, roles, () -> NoopRoleHierarchy.INSTANCE);
  }

  StoreSecondFactorInventorySource inventory() {
    return new StoreSecondFactorInventorySource(credentials, RP_ID);
  }

  Set<RoleName> rolesOf(String user) {
    return roles.findRoles(new RoleAssignmentKey(TenantId.DEFAULT, SubjectId.of(user)));
  }

  void grant(String user, RoleName role) {
    roles.setRoles(new RoleAssignmentKey(TenantId.DEFAULT, SubjectId.of(user)), Set.of(role));
  }

  /** An emulated key of the test model, with a packed attestation. */
  static EmulatedBrowser newKey() {
    return new EmulatedBrowser(ORIGIN, new PackedAuthenticator(new AAGUID(MODEL)));
  }

  /**
   * Registers a key for {@code user} as the key management of S4c would, in a session of its
   * own. The registering service confirms the fresh proof of that session; the service under
   * test keeps its fail-closed default.
   */
  WebAuthnCredentialRecord register(String user, EmulatedBrowser browser) {
    DefaultWebAuthnCeremonyService enrolment = DefaultWebAuthnCeremonyService.builder(
            configuration, credentials, accounts, rules())
        .signInPaths(paths)
        // SC004: confirms a proof of every method, also the method-aware check
        .freshProof(new eu.jsentinel.jcustos.webauthn.FreshProofCheck() {
              @Override
              public boolean hasFreshProof(
                  eu.jsentinel.jcustos.authorization.api.tenant.TenantId tenant,
                  eu.jsentinel.jcustos.logout.SubjectId subject,
                  eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding binding,
                  java.time.Duration maxAge, java.time.Instant now) {
                return true;
              }

              @Override
              public boolean hasFreshProof(
                  eu.jsentinel.jcustos.authorization.api.tenant.TenantId tenant,
                  eu.jsentinel.jcustos.logout.SubjectId subject,
                  eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding binding,
                  java.time.Duration maxAge, java.time.Instant now,
                  java.util.Set<
                      eu.jsentinel.jcustos.authentication.assurance.ProofMethod> accepted) {
                return true;
              }
            }, maxAgeOfSetup())
        .build();
    CeremonyBinding binding = CeremonyBinding.of("account-page-" + user, ORIGIN);
    CeremonyOptions options = success(enrolment.startRegistration(
        RegistrationRequest.forAccount(TenantId.DEFAULT, SubjectId.of(user), user, binding)));
    return success(enrolment.finishRegistration(options.id(), browser.create(options), binding));
  }

  private static java.time.Duration maxAgeOfSetup() {
    return DefaultWebAuthnCeremonyService.DEFAULT_FRESH_PROOF_MAX_AGE;
  }

  /** The bridge call Vaadin would send to the browser now; fails when there is none. */
  static PendingJavaScriptInvocation bridgeCall() {
    List<PendingJavaScriptInvocation> calls =
        UI.getCurrent().getInternals().dumpPendingJavaScriptInvocations().stream()
            .filter(call -> call.getInvocation().getExpression().contains("jcustosWebAuthn"))
            .toList();
    if (calls.size() != 1) {
      throw new AssertionError("expected one call of the WebAuthn bridge, found " + calls.size());
    }
    return calls.getFirst();
  }

  /**
   * The call that reads the fragment of the address on the enrolment page (SC090); fails when
   * there is none.
   */
  static PendingJavaScriptInvocation fragmentRead() {
    List<PendingJavaScriptInvocation> calls =
        UI.getCurrent().getInternals().dumpPendingJavaScriptInvocations().stream()
            .filter(call -> call.getInvocation().getExpression()
                .contains(EnrolmentLinkView.READ_FRAGMENT_SCRIPT))
            .toList();
    if (calls.size() != 1) {
      throw new AssertionError("expected one call that reads the fragment, found " + calls.size());
    }
    return calls.getFirst();
  }

  /** The options JSON the bridge call hands to {@code navigator.credentials}. */
  static String optionsOf(PendingJavaScriptInvocation call) {
    return call.getInvocation().getParameters().stream()
        .filter(String.class::isInstance).map(String.class::cast)
        .findFirst().orElseThrow(() -> new AssertionError("the bridge call carries no options"));
  }

  /** Completes the bridge call with the string the JavaScript module answers. */
  static void answer(PendingJavaScriptInvocation call, String moduleAnswer) {
    call.complete(JsonNodeFactory.instance.stringNode(moduleAnswer));
  }

  /** Completes the bridge call with the credential an emulated authenticator produced. */
  static void answerWithKey(PendingJavaScriptInvocation call, EmulatedBrowser browser) {
    answer(call, WebAuthnClientOutcome.OK_PREFIX + browser.get(optionsOf(call)));
  }

  static <T, E> T success(Result<T, E> result) {
    if (result instanceof Result.Failure<T, E> failure) {
      throw new AssertionError("expected success, got " + failure.error());
    }
    return result.getOrThrow();
  }
}
