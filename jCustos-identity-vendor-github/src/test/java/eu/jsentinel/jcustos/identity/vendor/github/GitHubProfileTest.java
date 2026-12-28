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
package eu.jsentinel.jcustos.identity.vendor.github;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.roles.InMemoryRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.jwt.api.JoseHeader;
import eu.jsentinel.jcustos.jwt.api.ValidatedJwt;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.oidc.api.UserInfoResponse;
import eu.jsentinel.jcustos.oidc.api.ValidatedIdToken;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

@DisplayName("GitHubProfile — UserInfo-only subject (no ID token)")
class GitHubProfileTest {

  private static ValidatedIdToken placeholderIdToken() {
    return idTokenWithSub("12345");
  }

  private static ValidatedIdToken idTokenWithSub(String sub) {
    return new ValidatedIdToken(new ValidatedJwt("c",
        new JoseHeader("RS256", Optional.empty(), Optional.empty()),
        Map.of("sub", sub), Instant.now()),
        Optional.empty(), Optional.empty(), Optional.empty(), List.of(), Optional.empty(),
        Optional.empty());
  }

  @Test
  @DisplayName("JS-SEC-039: anchors the subject to the immutable numeric id (sub), login is display-only")
  void anchorsSubjectToNumericIdNotLogin() {
    UserInfoResponse userInfo = new UserInfoResponse("12345",
        Map.of("sub", "12345", "login", "octocat", "name", "The Octocat"));
    JCustosSubject subject = GitHubProfile.INSTANCE.subjectMapper().orElseThrow()
        .map(placeholderIdToken(), Optional.of(userInfo));
    // the principal keys on the numeric id, NOT the reclaimable login "octocat"
    assertEquals("github#12345", subject.subjectId());
    assertEquals("The Octocat", subject.displayName());
    assertEquals("github", GitHubProfile.INSTANCE.id());
  }

  @Test
  @DisplayName("JS-SEC-039: falls back to the raw numeric `id` claim when `sub` is blank")
  void fallsBackToNumericIdClaim() {
    // a GitHub UserInfo whose `sub` was not populated but which carries the numeric `id`
    // as a JSON number — must still key on the id, not the login.
    UserInfoResponse userInfo = new UserInfoResponse("",
        Map.of("id", 12345, "login", "octocat"));
    JCustosSubject subject = GitHubProfile.INSTANCE.subjectMapper().orElseThrow()
        .map(placeholderIdToken(), Optional.of(userInfo));
    assertEquals("github#12345", subject.subjectId());
    assertEquals("octocat", subject.displayName());
  }

  @Test
  @DisplayName("JS-SEC-151: sub=login with a numeric id → the id wins, never the login")
  void numericIdWinsOverLoginInSub() {
    // the mapping every integrator writes by hand: /user has no `sub`, so `login` ends up there
    UserInfoResponse userInfo = new UserInfoResponse("octocat",
        Map.of("sub", "octocat", "id", 583231, "login", "octocat"));
    JCustosSubject subject = GitHubProfile.INSTANCE.subjectMapper().orElseThrow()
        .map(placeholderIdToken(), Optional.of(userInfo));
    assertEquals("github#583231", subject.subjectId());
    assertEquals("octocat", subject.displayName());
  }

  @Test
  @DisplayName("JS-SEC-151: sub=login without an id → IllegalArgumentException (fail closed)")
  void loginInSubWithoutIdFailsClosed() {
    UserInfoResponse userInfo = new UserInfoResponse("octocat",
        Map.of("sub", "octocat", "login", "octocat"));
    // not even a numeric id_token sub rescues a UserInfo that names no account id
    assertThrows(IllegalArgumentException.class, () -> GitHubProfile.INSTANCE.subjectMapper().orElseThrow()
        .map(placeholderIdToken(), Optional.of(userInfo)));
  }

  @Test
  @DisplayName("SL195: login, name and email are no subject source - without a numeric id the mapping fails, as the module description says")
  void loginNameAndEmail_areNoSubjectSource() throws Exception {
    UserInfoResponse userInfo = new UserInfoResponse("octocat", Map.of(
        "sub", "octocat", "login", "octocat", "name", "The Octocat",
        "email", "octocat@example.org"));
    assertThrows(IllegalArgumentException.class, () -> GitHubProfile.INSTANCE.subjectMapper()
        .orElseThrow().map(placeholderIdToken(), Optional.of(userInfo)));

    String description = java.nio.file.Files.readString(java.nio.file.Path.of("pom.xml"));
    assertTrue(description.contains("immutable numeric account id"), "the description names the key");
    assertTrue(description.contains("never subject sources"), "and rules out login and name");
  }

  @Test
  @DisplayName("JS-SEC-151: the id is read as an exact positive integer — Long, numeric string; not a fraction, not zero")
  void idClaimShapes() {
    var mapper = GitHubProfile.INSTANCE.subjectMapper().orElseThrow();
    assertEquals("github#583231", mapper.map(placeholderIdToken(), Optional.of(
        new UserInfoResponse("octocat", Map.of("id", 583231L)))).subjectId());
    assertEquals("github#583231", mapper.map(placeholderIdToken(), Optional.of(
        new UserInfoResponse("octocat", Map.of("id", "583231")))).subjectId());
    assertEquals("github#583231", mapper.map(placeholderIdToken(), Optional.of(
        new UserInfoResponse("octocat", Map.of("id", 583231.0d)))).subjectId());
    assertThrows(IllegalArgumentException.class, () -> mapper.map(placeholderIdToken(), Optional.of(
        new UserInfoResponse("octocat", Map.of("id", 583231.5d)))));
    assertThrows(IllegalArgumentException.class, () -> mapper.map(placeholderIdToken(), Optional.of(
        new UserInfoResponse("octocat", Map.of("id", 0)))));
    assertThrows(IllegalArgumentException.class, () -> mapper.map(placeholderIdToken(), Optional.of(
        new UserInfoResponse("octocat", Map.of("id", "octocat")))));
  }

  @Test
  @DisplayName("JS-SEC-151: without a UserInfo only a numeric id_token sub is accepted")
  void idTokenSubMustBeNumeric() {
    var mapper = GitHubProfile.INSTANCE.subjectMapper().orElseThrow();
    assertEquals("github#12345", mapper.map(idTokenWithSub("12345"), Optional.empty()).subjectId());
    assertThrows(IllegalArgumentException.class,
        () -> mapper.map(idTokenWithSub("octocat"), Optional.empty()));
  }
  private static ValidatedIdToken idTokenWithIssuer(String sub, String issuer) {
    return new ValidatedIdToken(new ValidatedJwt("c",
        new JoseHeader("RS256", Optional.empty(), Optional.empty()),
        Map.of("sub", sub, "iss", issuer), Instant.now()),
        Optional.empty(), Optional.empty(), Optional.empty(), List.of(), Optional.empty(),
        Optional.empty());
  }

  private static String subjectOf(GitHubProfile profile, ValidatedIdToken idToken,
                                  Optional<UserInfoResponse> userInfo) {
    return profile.subjectMapper().orElseThrow().map(idToken, userInfo).subjectId();
  }

  private static final UserInfoResponse ID_57 = new UserInfoResponse("57", Map.of("id", 57L));

  @Test
  @DisplayName("SC072: github.com keeps github#<id>")
  void githubComUnchanged() {
    assertEquals("github#57",
        subjectOf(GitHubProfile.INSTANCE, placeholderIdToken(), Optional.of(ID_57)));
    assertEquals(Optional.empty(), GitHubProfile.INSTANCE.host());
  }

  @Test
  @DisplayName("SC072: an Enterprise Server binds the id to its host, apart from github.com")
  void enterpriseServerIsSeparated() {
    String ghes = subjectOf(GitHubProfile.forHost("ghes.corp.example"), placeholderIdToken(),
        Optional.of(ID_57));
    assertEquals("github@ghes.corp.example#57", ghes);
    assertNotEquals(subjectOf(GitHubProfile.INSTANCE, placeholderIdToken(), Optional.of(ID_57)),
        ghes);
    assertEquals("github", GitHubProfile.forHost("ghes.corp.example").id());
  }

  @Test
  @DisplayName("SC072: two Enterprise Servers give different ids for id 1, with and without UserInfo")
  void twoEnterpriseServersAreSeparated() {
    UserInfoResponse id1 = new UserInfoResponse("1", Map.of("id", 1L));
    GitHubProfile a = GitHubProfile.forHost("ghes-a.corp.example");
    GitHubProfile b = GitHubProfile.forHost("ghes-b.corp.example");
    assertNotEquals(subjectOf(a, placeholderIdToken(), Optional.of(id1)),
        subjectOf(b, placeholderIdToken(), Optional.of(id1)));
    assertNotEquals(subjectOf(a, idTokenWithSub("1"), Optional.empty()),
        subjectOf(b, idTokenWithSub("1"), Optional.empty()));
    assertEquals("github@ghes-a.corp.example#1", subjectOf(a, idTokenWithSub("1"), Optional.empty()));
  }

  @Test
  @DisplayName("SC072: the host is normalised to lower case")
  void hostIsNormalised() {
    assertEquals(subjectOf(GitHubProfile.forHost("ghes.corp.example"), placeholderIdToken(),
            Optional.of(ID_57)),
        subjectOf(GitHubProfile.forHost("GHES.Corp.Example"), placeholderIdToken(),
            Optional.of(ID_57)));
    assertEquals(Optional.of("ghes.corp.example:8443"),
        GitHubProfile.forHost("ghes.corp.example:8443").host());
  }

  @Test
  @DisplayName("SC072: forHost refuses what is no host name, and github.com")
  void forHostRefusesBadHosts() {
    assertThrows(NullPointerException.class, () -> GitHubProfile.forHost(null));
    for (String refused : List.of("", "  ", "a#b", "a@b", "a/b", "a b", "-a.example",
        "a..b", "github.com", "api.github.com", "GitHub.com", "github.com:443",
        "ghes.example:0", "ghes.example:70000", "https://ghes.example")) {
      assertThrows(IllegalArgumentException.class, () -> GitHubProfile.forHost(refused), refused);
    }
  }

  @Test
  @DisplayName("SC072 (decision SC072-D1): an id token naming another instance as issuer is refused")
  void issuerMustNameTheInstance() {
    GitHubProfile a = GitHubProfile.forHost("ghes-a.corp.example");
    assertThrows(IllegalArgumentException.class, () ->
        subjectOf(a, idTokenWithIssuer("1", "https://ghes-b.corp.example"), Optional.empty()));
    assertThrows(IllegalArgumentException.class, () ->
        subjectOf(a, idTokenWithIssuer("57", "https://ghes-b.corp.example"), Optional.of(ID_57)));
    assertEquals("github@ghes-a.corp.example#1",
        subjectOf(a, idTokenWithIssuer("1", "https://ghes-a.corp.example"), Optional.empty()));
    assertEquals("github@ghes-a.corp.example#1",
        subjectOf(a, idTokenWithSub("1"), Optional.empty()));
    assertThrows(IllegalArgumentException.class, () -> subjectOf(GitHubProfile.INSTANCE,
        idTokenWithIssuer("57", "https://ghes-a.corp.example"), Optional.of(ID_57)),
        "a GHES issuer with the github.com profile is a misconfiguration");
    assertThrows(IllegalArgumentException.class, () -> subjectOf(GitHubProfile.INSTANCE,
        idTokenWithIssuer("57", "not a uri"), Optional.of(ID_57)));
    assertEquals("github#57", subjectOf(GitHubProfile.INSTANCE,
        idTokenWithIssuer("57", "https://github.com"), Optional.of(ID_57)));
    assertEquals("github#57", subjectOf(GitHubProfile.INSTANCE,
        idTokenWithIssuer("57", "https://api.github.com"), Optional.of(ID_57)));
  }

  @Test
  @DisplayName("SC072: a role stored for a github.com subject does not reach the GHES account with the same id")
  void storedRoleStaysWithItsInstance() {
    InMemoryRoleAssignmentStore store = new InMemoryRoleAssignmentStore();
    String githubCom = subjectOf(GitHubProfile.INSTANCE, placeholderIdToken(), Optional.of(ID_57));
    store.assignRole(new RoleAssignmentKey(TenantId.DEFAULT, SubjectId.of(githubCom)),
        new RoleName("admin"));
    String ghes = subjectOf(GitHubProfile.forHost("ghes.corp.example"), placeholderIdToken(),
        Optional.of(ID_57));
    assertEquals(Set.of(), store.findRoles(
        new RoleAssignmentKey(TenantId.DEFAULT, SubjectId.of(ghes))));
    assertEquals(Set.of(new RoleName("admin")), store.findRoles(
        new RoleAssignmentKey(TenantId.DEFAULT, SubjectId.of(githubCom))));
  }
}
