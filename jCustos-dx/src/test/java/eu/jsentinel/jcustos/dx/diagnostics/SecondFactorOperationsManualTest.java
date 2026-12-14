/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.dx.diagnostics;

import eu.jsentinel.jcustos.authentication.totp.AesGcmTotpSecretCipher;
import eu.jsentinel.jcustos.authentication.totp.TotpCipherFailure;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnConfigurationKeys;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S13 (V00.86.00): the operations guide {@code docs/operations/second-factors.md} names every
 * start-up finding of {@code .securityKeys(...)}, every configuration key of the security keys
 * with its environment variable and default, and the failure codes of the TOTP sealing keys.
 *
 * <p>The guide is what an operator reads when the start in {@code STRICT} is refused. A finding
 * added to {@link SecurityKeyDiagnosticCodes} or a configuration key added to
 * {@link WebAuthnConfigurationKeys} without a row in the guide leaves the operator with a code
 * nobody explains; a renamed key leaves the guide naming a key that has no effect. This test
 * reads the constants by reflection, so a new constant fails it until the guide follows.</p>
 */
@DisplayName("S13 — the operations guide covers every security-key finding and configuration key")
class SecondFactorOperationsManualTest {

  private static final Path GUIDE = Path.of("docs", "operations", "second-factors.md");

  /** The TOTP finding that shares the severity row of {@code webauthn/policy-conflict}. */
  private static final String TOTP_POLICY_CONFLICT = "totp/policy-conflict";

  /** A default value in a table row: "default `P7D`". */
  private static final Pattern DEFAULT_VALUE = Pattern.compile("default `([^`]+)`");

  @Test
  @DisplayName("every code of SecurityKeyDiagnosticCodes appears in the guide")
  void everyDiagnosticCodeIsDocumented() throws IOException {
    String guide = guide();
    Map<String, String> codes = stringConstants(SecurityKeyDiagnosticCodes.class);
    assertFalse(codes.isEmpty(), "SecurityKeyDiagnosticCodes declares no code - the reflection failed");
    assertEquals(List.of(), missing(guide, codes.values()),
        "codes of SecurityKeyDiagnosticCodes missing in " + GUIDE);
    assertEquals(List.of(), missing(guide, List.of(TOTP_POLICY_CONFLICT)));
  }

  @Test
  @DisplayName("every configuration key appears with its environment variable in one table row")
  void everyConfigurationKeyIsDocumentedWithItsVariable() throws IOException {
    String guide = guide();
    Map<String, String> constants = stringConstants(WebAuthnConfigurationKeys.class);
    List<String> offences = new ArrayList<>();
    int pairs = 0;
    for (Map.Entry<String, String> constant : constants.entrySet()) {
      if (!constant.getKey().endsWith("_PROPERTY")) {
        continue;
      }
      String stem = constant.getKey().substring(0, constant.getKey().length() - "_PROPERTY".length());
      String variable = constants.get(stem + "_ENV");
      if (variable == null) {
        offences.add(constant.getKey() + " has no _ENV constant");
        continue;
      }
      pairs++;
      if (!sameTableRow(guide, constant.getValue(), variable)) {
        offences.add("`" + constant.getValue() + "` and `" + variable + "` are not in one table row");
      }
    }
    assertEquals(5, pairs, "WebAuthnConfigurationKeys should pair five properties with variables");
    assertEquals(List.of(), offences);
    assertEquals(keysSetWhenEverythingIsSet(), constants.values().stream()
            .filter(value -> value.startsWith("jcustos.webauthn."))
            .sorted()
            .toList(),
        "the reflected properties are the keys the class reads");
  }

  @Test
  @DisplayName("the defaults the guide states are the defaults of SecurityKeyPolicy")
  void documentedDefaultsMatchThePolicy() throws IOException {
    String guide = guide();
    assertEquals(SecurityKeyPolicy.DEFAULT_ENROLMENT_GRACE_PERIOD,
        Duration.parse(documentedDefault(guide, WebAuthnConfigurationKeys.ENROLMENT_GRACE_PERIOD_PROPERTY)),
        "enrolment period default");
    assertEquals(SecurityKeyPolicy.DEFAULT_STEP_UP_MAX_AGE,
        Duration.parse(documentedDefault(guide, WebAuthnConfigurationKeys.STEP_UP_MAX_AGE_PROPERTY)),
        "step-up age default");
    assertTrue(sameTableRow(guide, WebAuthnConfigurationKeys.RECOVERY_CODE_COUNT_PROPERTY,
            "1 to " + SecurityKeyPolicy.MAX_RECOVERY_CODE_COUNT + ", default "
                + SecurityKeyPolicy.DEFAULT_RECOVERY_CODE_COUNT + " "),
        "recovery-code count range and default");
  }

  /** The ISO-8601 value after "default" in the table row of the property. */
  private static String documentedDefault(String guide, String property) {
    for (String line : guide.split("\n")) {
      if (line.startsWith("|") && line.contains("`" + property + "`")) {
        Matcher matcher = DEFAULT_VALUE.matcher(line);
        assertTrue(matcher.find(), "no default in the row of " + property + ": " + line);
        return matcher.group(1);
      }
    }
    throw new AssertionError("no table row names `" + property + "`");
  }

  @Test
  @DisplayName("the guide names the failure codes of the TOTP sealing keys")
  void totpKeyCodesAreDocumented() throws IOException {
    String guide = guide();
    assertEquals(List.of(), missing(guide, List.of(
        AesGcmTotpSecretCipher.KEY_REJECTED_CODE,
        TotpCipherFailure.UNKNOWN_KEY.code())));
  }

  @Test
  @DisplayName("the checks catch a guide that lacks a code or splits a key from its variable")
  void checksCatchAnIncompleteGuide() {
    String guide = """
        | `jcustos.webauthn.rp-id` | `JCUSTOS_WEBAUTHN_RP_ID` | the RP ID |
        | `jcustos.webauthn.origins` | x |
        | y | `JCUSTOS_WEBAUTHN_ORIGINS` |
        Findings: `webauthn/invalid-origin`.
        """;
    assertEquals(List.of(SecurityKeyDiagnosticCodes.INVALID_RP_ID),
        missing(guide, List.of(SecurityKeyDiagnosticCodes.INVALID_ORIGIN,
            SecurityKeyDiagnosticCodes.INVALID_RP_ID)));
    assertTrue(sameTableRow(guide, WebAuthnConfigurationKeys.RP_ID_PROPERTY,
        WebAuthnConfigurationKeys.RP_ID_ENV));
    assertFalse(sameTableRow(guide, WebAuthnConfigurationKeys.ORIGINS_PROPERTY,
        WebAuthnConfigurationKeys.ORIGINS_ENV));
  }

  /** The property names {@link WebAuthnConfigurationKeys#keysSet()} reports when every key is set. */
  private static List<String> keysSetWhenEverythingIsSet() {
    return new WebAuthnConfigurationKeys(name -> "set", name -> null).keysSet().stream()
        .sorted()
        .toList();
  }

  /** The values from {@code values} that the text does not name in backticks. */
  static List<String> missing(String text, Iterable<String> values) {
    List<String> missing = new ArrayList<>();
    for (String value : values) {
      if (!text.contains("`" + value + "`")) {
        missing.add(value);
      }
    }
    return missing;
  }

  /** Whether one line of the text names both values in backticks (or the second verbatim). */
  private static boolean sameTableRow(String text, String first, String second) {
    for (String line : text.split("\n")) {
      if (line.startsWith("|") && line.contains("`" + first + "`")
          && (line.contains("`" + second + "`") || line.contains(second))) {
        return true;
      }
    }
    return false;
  }

  /** Name to value of every public static final String field of the class. */
  private static Map<String, String> stringConstants(Class<?> type) {
    Map<String, String> constants = new TreeMap<>();
    for (Field field : type.getDeclaredFields()) {
      int modifiers = field.getModifiers();
      if (Modifier.isPublic(modifiers) && Modifier.isStatic(modifiers) && Modifier.isFinal(modifiers)
          && field.getType() == String.class) {
        try {
          constants.put(field.getName(), (String) field.get(null));
        } catch (IllegalAccessException unreachable) {
          throw new AssertionError("public constant not readable: " + field, unreachable);
        }
      }
    }
    return constants;
  }

  private static String guide() throws IOException {
    return Files.readString(RepositoryRoot.find().resolve(GUIDE));
  }
}
