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
package eu.jsentinel.jcustos.boundary;

import eu.jsentinel.jcustos.authentication.TokenService;
import eu.jsentinel.jcustos.credential.propagation.HeaderValue;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.classfile.MethodModel;
import java.lang.classfile.instruction.InvokeDynamicInstruction;
import java.lang.reflect.RecordComponent;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Structural guard for JS-SEC-127 / JS-SEC-088 (CWE-532): a record of
 * {@code jCustos-core} that carries a secret in a component must not rely on
 * the compiler-generated {@code toString()}, which prints every component.
 *
 * <p>The test walks the compiled main classes of the module, so a record added
 * later is covered without anyone remembering this test. A component counts as
 * secret-bearing when its name is one of {@link #SECRET_NAMES}, or one of
 * {@link #PACKAGE_NAMES} in the packages listed there: a component called
 * {@code value} holds the token itself in the credential packages
 * ({@code HeaderValue.value}, {@code BootstrapToken.value}), {@code code} the
 * authorisation code in the OAuth2 and OIDC packages, {@code body} the
 * response of a token endpoint. Since 00.87.00 (SL013, CWE-532) the names of a
 * stored password hash count as well - {@code encoded}, {@code encodedHash},
 * {@code storedHash}, {@code salt} everywhere (SC054 adds {@code passwordHash}, the carrier of
 * the initial administrator, and {@code innerHash}), and a {@code parameters} map in
 * the authentication package, which carries the salt of a {@code PasswordHash}
 * (the {@code parameters} of the credential packages are KDF costs). Since 00.87.00 (SL194,
 * SL190) the OAuth2 and OIDC packages add the state and nonce of a pending sign-in
 * ({@code stateKey}, {@code state}, {@code nonce}), the values that bind a session
 * ({@code sid}, {@code sessionState}), personal data ({@code claims}, {@code username}) and, in
 * the OAuth2 package, the foreign error value and free detail texts of a failure
 * ({@code oauthError}, {@code detail}). Since 00.87.00 (SC058, JS-SEC-117) the names of a live
 * session id count as well: {@code previousSessionId}, {@code currentSessionId} and
 * {@code terminatedSessionIds} everywhere, {@code sessionId} in the session and brute-force
 * packages (not everywhere: the audit and event records carry a {@code SessionRef} under that
 * name), and the session lists of a {@code LogoutOutcome} in the logout package. The module-local copies in the other modules keep their
 * package lists until decision T4-D2 settles one shared list; the six names of a stored
 * password hash are in every copy since SC054.</p>
 *
 * <p>Every other library module runs a copy of this guard with the same naming
 * rule (SA27 follow-up); a module cannot see another module's test classes. A
 * change of the rule belongs into every copy.</p>
 *
 * <p>A component whose <em>type</em> masks itself is not a leak: a
 * {@code SecretValue} or a {@code SelectorVerifierToken} prints
 * {@code <redacted>} whatever record holds it. The guard therefore skips a
 * component whose type belongs to this module and has a written
 * {@code toString()}; a {@code String}, a {@code char[]} or a {@code Map} never
 * qualifies.</p>
 */
@DisplayName("JS-SEC-127 — secret-bearing records override toString")
class SecretBearingRecordToStringGuardTest {

  /** Component names (lower case) that hold a plaintext secret, in every package. */
  private static final Set<String> SECRET_NAMES = Set.of(
      "token", "tokenplain", "plaintoken", "secret", "password",
      "refreshtoken", "accesstoken", "bootstraptoken", "idtoken", "idtokenhint",
      "accesstokenforathash", "privatekey", "clientsecret", "pkceverifier", "codeverifier",
      "proofcompact",
      // SL013 (CWE-532, CWE-916): stored password hashes and their salt; SC054 adds the
      // carrier of the initial administrator and the inner hash of an envelope
      "encoded", "encodedhash", "storedhash", "salt", "passwordhash", "innerhash",
      // SC058 (JS-SEC-117, CWE-532): live servlet session ids - the ids of a login rotation and
      // the sessions a back-channel logout ended
      "previoussessionid", "currentsessionid", "terminatedsessionids");

  /**
   * Further secret names in the packages (and sub-packages) given: the token itself in a
   * {@code value}, the authorisation code, and the body of a token-endpoint response.
   */
  private static final Map<String, Set<String>> PACKAGE_NAMES = Map.of(
      // SL013: the parameters of a password hash carry its salt; the parameters of the
      // credential packages are KDF costs (CalibrationProfile) and stay out of the rule
      "eu.jsentinel.jcustos.authentication", Set.of("value", "parameters"),
      "eu.jsentinel.jcustos.credential", Set.of("value"),
      "eu.jsentinel.jcustos.accountlifecycle", Set.of("value"),
      "eu.jsentinel.jcustos.bootstrap", Set.of("value"),
      // SL194 (CWE-532, CWE-359): the state and nonce of a pending sign-in, the values that
      // bind a session (sid, session_state) and personal data (user-info claims, the user
      // name of an introspection); SL190 (CWE-117): the foreign error value and free detail
      // texts of an OAuth2 failure
      "eu.jsentinel.jcustos.oauth2", Set.of("code", "codeforchash", "body",
          "statekey", "state", "nonce", "claims", "username", "sid", "sessionstate",
          "oautherror", "detail"),
      "eu.jsentinel.jcustos.oidc", Set.of("code", "codeforchash",
          "statekey", "state", "nonce", "claims", "username", "sid", "sessionstate"),
      "eu.jsentinel.jcustos.propagation", Set.of("body"),
      // SC058 (JS-SEC-117, CWE-532, decision SC058-D1): a session id of the session and
      // login-attempt contexts may be the live session cookie; the session ids the logout
      // service reports are those the registry handed out. Package-bound: the audit and event
      // records carry a SessionRef under the same name by contract.
      "eu.jsentinel.jcustos.session", Set.of("sessionid"),
      "eu.jsentinel.jcustos.bruteforce", Set.of("sessionid"),
      "eu.jsentinel.jcustos.logout", Set.of("sessionid", "endedsessions", "incompletesessions"));

  private static final String MODULE_PACKAGE = "eu.jsentinel.jcustos";

  private record Plain(String token) {
  }

  private record Masked(String token) {
    @Override
    public String toString() {
      return "Masked[token=***]";
    }
  }

  private record HoldsMasked(Masked token) {
  }

  /** SC058: the name of a rotated session id counts in every package. */
  private record Rotated(String previousSessionId) {
  }

  @Test
  @DisplayName("the detector tells a generated toString from a written one")
  void detectorSelfCheck() throws Exception {
    assertTrue(hasGeneratedToString(Plain.class));
    assertFalse(hasGeneratedToString(Masked.class));
    assertTrue(masksItself(Masked.class));
    assertFalse(masksItself(Plain.class));
    assertFalse(masksItself(String.class));
    assertFalse(masksItself(char[].class));
    assertEquals(List.of("token"), secretComponents(Plain.class));
    assertEquals(List.of(), secretComponents(HoldsMasked.class),
        "a component of a self-masking type is not a leak");
    assertEquals(List.of("previousSessionId"), secretComponents(Rotated.class));
  }

  @Test
  @DisplayName("no record with a secret-bearing component keeps the generated toString")
  void secretBearingRecordsOverrideToString() throws Exception {
    Path classes = mainClasses();
    List<Class<?>> records = recordsUnder(classes);

    // Self-check: the walk found the module's records, among them two known ones.
    assertTrue(records.size() >= 100,
        "expected the record types of jCustos-core under " + classes + ", found " + records.size());
    assertTrue(records.contains(HeaderValue.class), "HeaderValue was not visited");
    assertTrue(records.contains(TokenService.TokenPair.class), "TokenPair was not visited");

    Set<String> offenders = new TreeSet<>();
    Set<String> guarded = new TreeSet<>();
    for (Class<?> record : records) {
      List<String> secrets = secretComponents(record);
      if (secrets.isEmpty()) {
        continue;
      }
      guarded.add(record.getName());
      if (hasGeneratedToString(record)) {
        offenders.add(record.getName() + " " + secrets);
      }
    }

    assertTrue(offenders.isEmpty(),
        "records with a secret-bearing component must override toString() and mask it "
            + "(JS-SEC-127, CWE-532): " + offenders);
    // Self-check of the naming rule: the records of the finding are recognised.
    assertTrue(guarded.containsAll(Set.of(
            "eu.jsentinel.jcustos.credential.propagation.HeaderValue",
            "eu.jsentinel.jcustos.authentication.TokenService$TokenPair",
            "eu.jsentinel.jcustos.authentication.StoreBackedRememberMeService$IssuedToken",
            "eu.jsentinel.jcustos.accountlifecycle.PasswordResetService$IssuedToken",
            "eu.jsentinel.jcustos.accountlifecycle.EmailVerificationService$IssuedToken",
            "eu.jsentinel.jcustos.bootstrap.CreateInitialAdminCommand",
            "eu.jsentinel.jcustos.bootstrap.BootstrapToken",
            "eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow$CallbackParams",
            "eu.jsentinel.jcustos.oauth2.api.StateEntry",
            "eu.jsentinel.jcustos.oauth2.http.OAuth2FormPost$Outcome",
            "eu.jsentinel.jcustos.oidc.api.IdTokenExpectations",
            "eu.jsentinel.jcustos.authentication.PasswordHash",
            // SC054: the carrier of the initial administrator's password hash
            "eu.jsentinel.jcustos.bootstrap.NewAdministrator",
            // SL194 and SL190: state, nonce, personal data and foreign error values
            "eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow$AuthorizationRequest",
            "eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow$StartRequestParams",
            "eu.jsentinel.jcustos.oauth2.api.CallbackResult",
            "eu.jsentinel.jcustos.oauth2.api.IntrospectionResult",
            "eu.jsentinel.jcustos.oidc.api.LogoutRequest",
            "eu.jsentinel.jcustos.oidc.api.UserInfoResponse",
            "eu.jsentinel.jcustos.oidc.api.ValidatedIdToken",
            "eu.jsentinel.jcustos.oidc.api.BackChannelLogoutToken",
            "eu.jsentinel.jcustos.oauth2.api.OAuth2Error$ProtocolError",
            "eu.jsentinel.jcustos.oauth2.api.OAuth2Error$AuthorizationDenied",
            "eu.jsentinel.jcustos.oauth2.api.OAuth2Error$StateInvalid",
            "eu.jsentinel.jcustos.oauth2.api.OAuth2Error$MalformedResponse",
            // SC058: session ids of a back-channel logout, the policy and throttle contexts
            // and the logout outcome
            "eu.jsentinel.jcustos.oidc.api.BackChannelLogoutOutcome$Accepted",
            "eu.jsentinel.jcustos.session.SessionContext",
            "eu.jsentinel.jcustos.bruteforce.LoginAttemptContext",
            "eu.jsentinel.jcustos.logout.LogoutOutcome")),
        "the naming rule no longer recognises a known secret-bearing record: " + guarded);
  }

  private static List<String> secretComponents(Class<?> record) throws IOException {
    Set<String> packageNames = new TreeSet<>();
    PACKAGE_NAMES.forEach((pkg, names) -> {
      if (record.getPackageName().equals(pkg) || record.getPackageName().startsWith(pkg + ".")) {
        packageNames.addAll(names);
      }
    });
    List<String> found = new ArrayList<>();
    for (RecordComponent component : record.getRecordComponents()) {
      String name = component.getName().toLowerCase(Locale.ROOT);
      boolean secretName = SECRET_NAMES.contains(name) || packageNames.contains(name);
      if (secretName && !masksItself(component.getType())) {
        found.add(component.getName());
      }
    }
    return found;
  }

  /**
   * @return whether {@code type} is a class of this module with a written
   *     {@code toString()} — the type then decides what is printed, not the
   *     record that holds it
   */
  private static boolean masksItself(Class<?> type) throws IOException {
    if (type.isPrimitive() || type.isArray()
        || !type.getPackageName().startsWith(MODULE_PACKAGE)) {
      return false;
    }
    if (type.isRecord()) {
      return !hasGeneratedToString(type);
    }
    try {
      type.getDeclaredMethod("toString");
      return true;
    } catch (NoSuchMethodException inherited) {
      return false;
    }
  }

  /** Root of the compiled main classes of jCustos-core, located through a main class. */
  private static Path mainClasses() throws URISyntaxException {
    Path location = Path.of(
        HeaderValue.class.getProtectionDomain().getCodeSource().getLocation().toURI());
    assertTrue(Files.isDirectory(location),
        "the guard walks a class directory; jCustos-core is on the class path as " + location);
    return location;
  }

  private static List<Class<?>> recordsUnder(Path classes) throws IOException {
    List<Class<?>> records = new ArrayList<>();
    ClassLoader loader = HeaderValue.class.getClassLoader();
    try (Stream<Path> files = Files.walk(classes)) {
      for (Path file : (Iterable<Path>) files.filter(
          f -> f.toString().endsWith(".class"))::iterator) {
        String relative = classes.relativize(file).toString();
        if (relative.endsWith("module-info.class") || relative.endsWith("package-info.class")) {
          continue;
        }
        String name = relative.substring(0, relative.length() - ".class".length())
            .replace(file.getFileSystem().getSeparator(), ".");
        Class<?> type;
        try {
          type = Class.forName(name, false, loader);
        } catch (ClassNotFoundException | LinkageError unloadable) {
          throw new IllegalStateException("cannot load " + name, unloadable);
        }
        if (type.isRecord()) {
          records.add(type);
        }
      }
    }
    return records;
  }

  /**
   * A record's implicit {@code toString()} is compiled to an {@code invokedynamic}
   * call of {@code java.lang.runtime.ObjectMethods.bootstrap}; a written one is not.
   */
  private static boolean hasGeneratedToString(Class<?> record) throws IOException {
    String resource = record.getName().replace('.', '/') + ".class";
    byte[] bytes;
    try (var in = record.getClassLoader().getResourceAsStream(resource)) {
      assertTrue(in != null, "class file not found: " + resource);
      bytes = in.readAllBytes();
    }
    ClassModel model = ClassFile.of().parse(bytes);
    for (MethodModel method : model.methods()) {
      if (method.methodName().equalsString("toString")
          && method.methodType().equalsString("()Ljava/lang/String;")) {
        return method.code().map(code -> code.elementStream().anyMatch(
            element -> element instanceof InvokeDynamicInstruction indy
                && indy.bootstrapMethod().owner().descriptorString()
                    .equals("Ljava/lang/runtime/ObjectMethods;"))).orElse(false);
      }
    }
    throw new IllegalStateException("record without toString(): " + record.getName());
  }
}
