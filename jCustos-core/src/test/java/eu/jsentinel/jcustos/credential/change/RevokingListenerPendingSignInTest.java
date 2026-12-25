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
package eu.jsentinel.jcustos.credential.change;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC016 (CWE-613, CWE-367): {@link RevokingCredentialChangeListener.Builder#pendingSignIns}
 * ends the sign-ins that wait for their second factor after every credential change, with the
 * subject the resolver names and in the tenant of the change. A small real retirer records the
 * calls; a failing one answers {@code Result.failure}. No mocks.
 */
@DisplayName("SC016: RevokingCredentialChangeListener ends pending sign-ins")
class RevokingListenerPendingSignInTest {

  static final Instant AT = Instant.parse("2026-12-22T09:00:00Z");
  static final TenantId ACME = new TenantId("acme");

  /** Records every call; answers the configured result. */
  static final class RecordingRetirer implements PendingSignInRetirer {
    final List<String> calls = new CopyOnWriteArrayList<>();
    private final Result<Integer, String> answer;

    RecordingRetirer(Result<Integer, String> answer) {
      this.answer = answer;
    }

    @Override
    public Result<Integer, String> retireOpen(SubjectId subject) {
      calls.add("own:" + subject.value());
      return answer;
    }

    @Override
    public Result<Integer, String> retireOpen(TenantId tenant, SubjectId subject) {
      calls.add(tenant.value() + ":" + subject.value());
      return answer;
    }
  }

  final InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();

  @ParameterizedTest
  @EnumSource(CredentialChangeListener.Cause.class)
  @DisplayName("every cause retires the pending sign-ins of the resolved subject")
  void everyCause_retiresTheResolvedSubject(CredentialChangeListener.Cause cause) {
    RecordingRetirer retirer = new RecordingRetirer(Result.success(1));
    RevokingCredentialChangeListener listener = RevokingCredentialChangeListener.builder()
        .versionStore(versions).pendingSignIns(retirer)
        .subjectResolver(username -> SubjectId.of("user-" + username))
        .failClosed().build();

    listener.credentialChanged("alice", cause, AT);

    assertEquals(List.of("own:user-alice"), retirer.calls);
  }

  @Test
  @DisplayName("a change with a tenant retires in that tenant")
  void tenantOfTheChange_isPassedOn() {
    RecordingRetirer retirer = new RecordingRetirer(Result.success(0));
    RevokingCredentialChangeListener listener = RevokingCredentialChangeListener.builder()
        .versionStore(versions).pendingSignIns(retirer).build();

    listener.credentialChanged(ACME, "alice", CredentialChangeListener.Cause.PASSWORD_RESET, AT);

    assertEquals(List.of("acme:alice"), retirer.calls);
  }

  @Test
  @DisplayName("fail-closed: a retirer that answers a failure is reported, the version is still raised")
  void failClosed_reportsAFailedRetirement() {
    RecordingRetirer retirer = new RecordingRetirer(
        Result.failure("authentication/interim-token-unavailable"));
    RevokingCredentialChangeListener listener = RevokingCredentialChangeListener.builder()
        .versionStore(versions).pendingSignIns(retirer).failClosed().build();

    IllegalStateException reported = assertThrows(IllegalStateException.class,
        () -> listener.credentialChanged("alice", CredentialChangeListener.Cause.PASSWORD_RESET,
            AT));

    assertTrue(reported.getMessage().contains(
        RevokingCredentialChangeListener.PENDING_SIGN_IN_STEP), reported.getMessage());
    assertEquals(new JCustosVersion(1),
        versions.current(new JCustosVersionKey(TenantId.DEFAULT, SubjectId.of("alice"))));
  }

  @Test
  @DisplayName("fail-closed: a retirer that throws is reported as a failed step")
  void failClosed_reportsAThrowingRetirer() {
    PendingSignInRetirer throwing = new PendingSignInRetirer() {
      @Override
      public Result<Integer, String> retireOpen(SubjectId subject) {
        throw new IllegalStateException("store down");
      }

      @Override
      public Result<Integer, String> retireOpen(TenantId tenant, SubjectId subject) {
        throw new IllegalStateException("store down");
      }
    };
    RevokingCredentialChangeListener listener = RevokingCredentialChangeListener.builder()
        .versionStore(versions).pendingSignIns(throwing).failClosed().build();

    IllegalStateException reported = assertThrows(IllegalStateException.class,
        () -> listener.credentialChanged("alice", CredentialChangeListener.Cause.ACCOUNT_LOCKED,
            AT));
    assertTrue(reported.getMessage().contains(
        RevokingCredentialChangeListener.PENDING_SIGN_IN_STEP), reported.getMessage());
  }

  @Test
  @DisplayName("without fail-closed a failed retirement is logged only")
  void lenient_logsOnly() {
    RecordingRetirer retirer = new RecordingRetirer(Result.failure("down"));
    RevokingCredentialChangeListener listener = RevokingCredentialChangeListener.builder()
        .versionStore(versions).pendingSignIns(retirer).build();

    assertDoesNotThrow(() -> listener.credentialChanged("alice",
        CredentialChangeListener.Cause.PASSWORD_CHANGED, AT));
    assertEquals(1, retirer.calls.size());
  }
}
