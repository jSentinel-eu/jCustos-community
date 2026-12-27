package eu.jsentinel.jcustos.events.wire;

/*-
 * #%L
 * jCustos Events — Security Event Bus core
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.EventMetadata;
import eu.jsentinel.jcustos.events.api.JCustosEventSeverity;
import eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelope;
import eu.jsentinel.jcustos.events.bus.ConsumePipeline;
import eu.jsentinel.jcustos.events.bus.JCustosEventVerificationResult;
import eu.jsentinel.jcustos.events.replay.InMemoryReplayStore;
import eu.jsentinel.jcustos.events.sequence.InMemorySequenceStore;
import eu.jsentinel.jcustos.events.sequence.SequenceValidator;
import eu.jsentinel.jcustos.events.sequence.SequenceViolationStrategy;
import eu.jsentinel.jcustos.events.signature.SignatureAlgorithms;
import eu.jsentinel.jcustos.events.types.LoginSucceededEvent;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Scanner;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Wire-level regression tests of the 2026-11-10 security analysis: field
 * length bound (JS-SEC-104), Unicode line separators (JS-SEC-110) and
 * unpaired surrogates (JS-SEC-111); of the 2026-12-22 re-check: strict JSON
 * grammar and known fields only (SL168), bounded decode errors (SL169). Real
 * signing and verification. No mocks.
 */
@DisplayName("EnvelopeWireCodec / WireJson — hardening (JS-SEC-104, -110, -111, SL168, SL169)")
class EnvelopeWireHardeningTest {

  private final EnvelopeWireCodec codec = new EnvelopeWireCodec();
  private final WireFixtures fx = new WireFixtures();

  private SignedJCustosEventEnvelope signedFor(String subject) {
    EventMetadata meta = EventMetadata.create(TenantId.DEFAULT, SubjectId.of(subject),
        WireFixtures.T0, JCustosEventSeverity.INFO);
    return fx.newPublishPipeline().toEnvelope(new LoginSucceededEvent(meta, "password"));
  }

  private ConsumePipeline consumer() {
    return new ConsumePipeline(fx.keyManagement, SignatureAlgorithms.defaults(),
        new InMemoryReplayStore(), new InMemorySequenceStore(), new SequenceValidator(),
        SequenceViolationStrategy.REJECT, fx.allowAll);
  }

  private static List<String> lines(String text) {
    List<String> lines = new ArrayList<>();
    try (Scanner scanner = new Scanner(text)) {
      while (scanner.hasNextLine()) {
        lines.add(scanner.nextLine());
      }
    }
    return lines;
  }

  // ---- JS-SEC-111 ----------------------------------------------------------

  @Test
  @DisplayName("JS-SEC-111: a signed '?' cannot be swapped for a lone surrogate on the wire")
  void loneSurrogateEscapeIsADecodeError() {
    SignedJCustosEventEnvelope signed = signedFor("a?b");
    String wire = codec.encode(signed);
    assertTrue(wire.contains("\"subjectId\":\"a?b\""));
    // the transport attacker rewrites the signed '?' into an escaped lone surrogate
    String swapped = wire.replace("\"subjectId\":\"a?b\"", "\"subjectId\":\"a\\ud800b\"");
    assertFalse(wire.equals(swapped));

    assertTrue(codec.decode(swapped).isFailure(),
        "an envelope with an unpaired surrogate must not decode");
    // the untouched envelope still decodes and verifies
    SignedJCustosEventEnvelope decoded = codec.decode(wire).getOrThrow();
    assertEquals(signed, decoded);
    assertTrue(consumer().verify(decoded, WireFixtures.T0).isValid());
  }

  @Test
  @DisplayName("JS-SEC-111: lone surrogates are refused raw, escaped, high, low and reversed")
  void everyFormOfLoneSurrogateIsRefused() {
    for (String value : List.of(
        "a\\ud800b",                 // escaped lone high surrogate
        "a\\udc00b",                 // escaped lone low surrogate
        "a\\udc00\\ud800b",          // escaped pair in the wrong order
        "a\\ud800",                  // high surrogate at the end
        "a" + (char) 0xD800 + "b",   // raw lone high surrogate
        "a" + (char) 0xDC00 + "b")) {
      assertThrows(EventWireException.class,
          () -> WireJson.parseObject("{\"subjectId\":\"" + value + "\"}"), value);
    }
  }

  @Test
  @DisplayName("JS-SEC-111: a proper surrogate pair still round-trips and verifies")
  void surrogatePairStillWorks() {
    String emoji = new String(Character.toChars(0x1F600));
    SignedJCustosEventEnvelope signed = signedFor("user-" + emoji);

    SignedJCustosEventEnvelope decoded = codec.decode(codec.encode(signed)).getOrThrow();

    assertEquals(signed, decoded);
    assertTrue(consumer().verify(decoded, WireFixtures.T0).isValid());
    assertEquals("user-" + emoji,
        WireJson.parseObject("{\"s\":\"user-\\ud83d\\ude00\"}").get("s"),
        "an escaped pair decodes to the supplementary character");
  }

  // ---- JS-SEC-104 ----------------------------------------------------------

  @Test
  @DisplayName("JS-SEC-104: an identifier field beyond the bound is a decode error that names no value")
  void oversizedFieldIsADecodeError() {
    String wire = codec.encode(fx.signedEnvelope());
    String marker = "ZZ-oversized-ZZ";
    String oversized = wire.replaceFirst("\"envelopeId\":\"[^\"]*\"",
        "\"envelopeId\":\"" + marker + "A".repeat(1_000_000) + "\"");

    String error = codec.decode(oversized).fold(ok -> "", failure -> failure);
    assertTrue(error.contains("envelopeId"), error);
    assertTrue(error.contains(String.valueOf(EnvelopeWireCodec.DEFAULT_MAX_FIELD_LENGTH)), error);
    assertFalse(error.contains(marker), "the error must not echo the value");
    assertTrue(error.length() < 200, "the error itself stays short: " + error.length());
  }

  @Test
  @DisplayName("ER27: an expiresAt before issuedAt is a decode error that names no value")
  void windowEndingBeforeItBeginsIsADecodeError() {
    String wire = codec.encode(fx.signedEnvelope());
    String before = WireFixtures.T0.minusSeconds(1).toString();
    String reversed = wire.replaceFirst("\"expiresAt\":\"[^\"]*\"",
        "\"expiresAt\":\"" + before + "\"");

    String error = codec.decode(reversed).fold(ok -> "", failure -> failure);
    assertTrue(error.contains("expiresAt"), error);
    assertFalse(error.contains(before), "the error must not echo the value");
    assertTrue(codec.decode(wire).isSuccess());
  }

  @Test
  @DisplayName("JS-SEC-104: the bound is inclusive, applies to every textual field and is configurable")
  void boundIsInclusiveAndConfigurable() {
    String wire = codec.encode(fx.signedEnvelope());
    String atLimit = "c".repeat(EnvelopeWireCodec.DEFAULT_MAX_FIELD_LENGTH);
    String overLimit = atLimit + "c";

    assertTrue(codec.decode(wire.replaceFirst("\"correlationId\":\"[^\"]*\"",
        "\"correlationId\":\"" + atLimit + "\"")).isSuccess());
    for (String field : List.of("envelopeId", "eventId", "eventType", "tenantId", "subjectId",
        "producerId", "correlationId", "keyId", "signatureAlgorithm", "payloadContentType",
        "payloadHashAlgorithm", "canonicalPayloadHash")) {
      assertTrue(codec.decode(wire.replaceFirst("\"" + field + "\":\"[^\"]*\"",
          "\"" + field + "\":\"" + overLimit + "\"")).isFailure(), field);
    }
    assertTrue(new EnvelopeWireCodec(1_024).decode(wire.replaceFirst(
        "\"subjectId\":\"[^\"]*\"", "\"subjectId\":\"" + overLimit + "\"")).isSuccess(),
        "an installation with long subject ids raises the bound");
    assertThrows(IllegalArgumentException.class, () -> new EnvelopeWireCodec(0));
  }

  // ---- JS-SEC-110 ----------------------------------------------------------

  @Test
  @DisplayName("JS-SEC-110: Unicode line terminators are escaped, so one envelope is one line")
  void lineTerminatorsAreEscapedOnTheWire() {
    for (int separator : new int[]{0x0085, 0x2028, 0x2029, 0x007F, 0x009F}) {
      String hostile = "x" + (char) separator + "{\"forged\":\"record\"}";
      SignedJCustosEventEnvelope signed = signedFor(hostile);

      String wire = codec.encode(signed);
      String metadata = codec.encodeMetadata(signed);

      assertEquals(1, lines(wire).size(), "U+" + Integer.toHexString(separator));
      assertEquals(1, lines(metadata).size(), "U+" + Integer.toHexString(separator));
      assertTrue(wire.indexOf(separator) < 0, "the raw character must not be on the wire");
      assertTrue(wire.contains(String.format("x\\u%04x", separator)), wire);
      // the escape is plain JSON: the value, and with it the signature, is unchanged
      SignedJCustosEventEnvelope decoded = codec.decode(wire).getOrThrow();
      assertEquals(signed, decoded);
      assertTrue(consumer().verify(decoded, WireFixtures.T0).isValid());
    }
  }

  @Test
  @DisplayName("JS-SEC-110: ordinary text, non-ASCII letters included, is written byte for byte as before")
  void ordinaryTextIsNotEscaped() {
    Map<String, Object> fields = new LinkedHashMap<>();
    fields.put("subjectId", "Zoë Müller <zoe@example.org>");
    fields.put("sequence", 7L);

    assertEquals("{\"subjectId\":\"Zoë Müller <zoe@example.org>\",\"sequence\":7}",
        WireJson.writeObject(fields));
  }

  // Since 00.87.00 a broken instant is no longer quoted at all (SL169) and a
  // raw LINE FEED inside a string is refused by the parser (SL168); the one
  // text of the body an error still quotes is the name of an unknown field,
  // so the scrubber is exercised through that.
  @Test
  @DisplayName("JS-SEC-110: a decode error carries neither Unicode line separators nor format characters")
  void decodeErrorIsOneLine() {
    String wire = codec.encode(fx.signedEnvelope());
    for (int separator : new int[]{0x2028, 0x2029, 0x0085, 0x202E, 0x000A}) {
      String hostileText = "2026" + (char) separator + "FORGED-LINE";
      String badInstant = wire.replaceFirst("\"occurredAt\":\"[^\"]*\"",
          "\"occurredAt\":\"" + hostileText + "\"");
      String badKey = insertAfter(wire, "{", "\"" + hostileText + "\":\"v\",");

      for (String bad : List.of(badInstant, badKey)) {
        String error = codec.decode(bad).fold(ok -> "", failure -> failure);

        assertFalse(error.isEmpty());
        assertTrue(error.indexOf(separator) < 0, "U+" + Integer.toHexString(separator));
        assertEquals(1, lines(error).size(), error);
        if (separator == 0x000A) {
          assertTrue(error.contains("unescaped control character in string at "), error);
          assertFalse(error.contains("FORGED"), error);
        } else if (bad == badKey) {
          assertTrue(error.contains("unknown field '2026?FORGED-LINE'"), error);
        } else {
          assertTrue(error.contains("field 'occurredAt' is not an ISO-8601 instant"), error);
          assertFalse(error.contains("FORGED"), error);
        }
      }
    }
  }

  // ---- SL168 ---------------------------------------------------------------

  /** Inserts {@code text} right after the first occurrence of {@code anchor}. */
  private static String insertAfter(String wire, String anchor, String text) {
    int at = wire.indexOf(anchor);
    assertTrue(at >= 0, anchor);
    return wire.substring(0, at + anchor.length()) + text
        + wire.substring(at + anchor.length());
  }

  private static String digitsOf(String wire) {
    int start = wire.indexOf("\"sequence\":") + "\"sequence\":".length();
    int end = start;
    while (Character.isDigit(wire.charAt(end))) {
      end++;
    }
    return wire.substring(start, end);
  }

  @Test
  @DisplayName("SL168: twelve altered forms of a signed envelope are decode errors; the original still decodes")
  void alteredWireFormsAreRefused() {
    SignedJCustosEventEnvelope signed = fx.signedEnvelope();
    String wire = codec.encode(signed);
    String sequence = digitsOf(wire);
    StringBuilder arabicIndic = new StringBuilder();
    sequence.chars().forEach(c -> arabicIndic.append((char) (0x0660 + c - '0')));
    String signature = ENCODED_SIGNATURE.matcher(wire).results().findFirst().orElseThrow()
        .group(1);
    assertTrue(signature.endsWith("="), "an Ed25519 signature is padded: " + signature);

    Map<String, String> variants = new LinkedHashMap<>();
    variants.put("duplicate key", insertAfter(wire, "{", "\"tenantId\":\"globex\","));
    variants.put("Unicode digits", wire.replace("\"sequence\":" + sequence,
        "\"sequence\":" + arabicIndic));
    variants.put("leading zeros", wire.replace("\"sequence\":" + sequence,
        "\"sequence\":000" + sequence));
    variants.put("signed escape", insertAfter(wire, "\"correlationId\":\"", "\\u+061"));
    variants.put("EM SPACE", insertAfter(wire, "{", String.valueOf((char) 0x2003)));
    variants.put("UNIT SEPARATOR", insertAfter(wire, ",", String.valueOf((char) 0x001F)));
    variants.put("raw TAB in a string", insertAfter(wire, "\"correlationId\":\"", "\t"));
    variants.put("raw U+0001 in a string", insertAfter(wire, "\"correlationId\":\"",
        String.valueOf((char) 0x0001)));
    variants.put("unknown field", insertAfter(wire, "{", "\"severity\":\"CRITICAL\","));
    variants.put("numeric causationId", insertAfter(wire, "{", "\"causationId\":7,"));
    variants.put("Base64 without padding", wire.replace("\"signature\":\"" + signature + "\"",
        "\"signature\":\"" + signature.replace("=", "") + "\""));
    variants.put("non-zero trailing bits", wire.replace("\"signature\":\"" + signature + "\"",
        "\"signature\":\"" + withTrailingBits(signature) + "\""));

    for (Map.Entry<String, String> variant : variants.entrySet()) {
      assertFalse(wire.equals(variant.getValue()), variant.getKey());
      String error = codec.decode(variant.getValue()).fold(ok -> "", failure -> failure);
      assertFalse(error.isEmpty(), variant.getKey() + " was decoded");
      assertTrue(error.length() < 200, variant.getKey() + ": " + error);
      for (String value : List.of("globex", "CRITICAL", signature)) {
        assertFalse(error.contains(value), variant.getKey() + ": " + error);
      }
    }
    assertTrue(codec.decode(variants.get("unknown field")).fold(ok -> "", failure -> failure)
        .contains("unknown field 'severity'"));
    assertTrue(codec.decode(variants.get("raw TAB in a string")).fold(ok -> "", failure -> failure)
        .contains("unescaped control character in string at "));

    SignedJCustosEventEnvelope decoded = codec.decode(wire).getOrThrow();
    assertEquals(signed, decoded);
    assertTrue(consumer().verify(decoded, WireFixtures.T0).isValid());
  }

  @Test
  @DisplayName("SL168: an envelope with a causation id still round-trips")
  void causationIdStillRoundTrips() {
    SignedJCustosEventEnvelope signed = fx.signedEnvelope();
    String wire = codec.encode(signed);
    String withCausation = insertAfter(wire, "{", "\"causationId\":\"cause-1\",");
    // a string causation id is read as before (it is signed, so this one would not verify)
    SignedJCustosEventEnvelope decoded = codec.decode(withCausation).getOrThrow();
    assertEquals("cause-1", decoded.causationId().value());
  }

  private static final java.util.regex.Pattern ENCODED_SIGNATURE =
      java.util.regex.Pattern.compile("\"signature\":\"([^\"]*)\"");

  // The last Base64 character before the padding with one of its unused low bits set.
  private static String withTrailingBits(String padded) {
    int last = padded.indexOf('=') - 1;
    String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int index = alphabet.indexOf(padded.charAt(last));
    return padded.substring(0, last) + alphabet.charAt(index ^ 1) + padded.substring(last + 1);
  }

  // ---- SL169 ---------------------------------------------------------------

  @Test
  @DisplayName("SL169: a number of a million digits is a short decode error without the digits")
  void hugeNumberIsAShortDecodeError() {
    String bare = codec.decode("{\"sequence\":" + "9".repeat(1_000_000) + "}")
        .fold(ok -> "", failure -> failure);
    String wire = codec.encode(fx.signedEnvelope());
    String inEnvelope = codec.decode(wire.replace("\"sequence\":" + digitsOf(wire),
        "\"sequence\":" + "9".repeat(1 << 20))).fold(ok -> "", failure -> failure);

    for (String error : List.of(bare, inEnvelope)) {
      assertFalse(error.isEmpty());
      assertTrue(error.length() < 200, "the error stays short: " + error.length());
      assertFalse(error.contains("9".repeat(21)), error);
      assertTrue(error.contains("characters"), error);
    }
  }

  private static final java.util.regex.Pattern ENCODED_OCCURRED_AT =
      java.util.regex.Pattern.compile("\"occurredAt\":\"([^\"]*)\"");

  @Test
  @DisplayName("SL169: no decode error quotes a value - instants, short overflows, negative sequences, escapes")
  void decodeErrorsQuoteNoValue() {
    String wire = codec.encode(fx.signedEnvelope());
    String occurredAt = ENCODED_OCCURRED_AT.matcher(wire).results().findFirst().orElseThrow()
        .group(1);
    String secret = "SECRET-VALUE-" + "z".repeat(60);
    String sequence = "\"sequence\":" + digitsOf(wire);

    Map<String, String> expected = new LinkedHashMap<>();
    expected.put(wire.replace("\"occurredAt\":\"" + occurredAt + "\"",
        "\"occurredAt\":\"" + secret + "\""), "field 'occurredAt' is not an ISO-8601 instant");
    expected.put(wire.replace(sequence, "\"sequence\":-424242"),
        "field 'sequence' must not be negative");
    expected.put(wire.replace(sequence, "\"sequence\":98765432109876543210"),
        "number out of range at ");
    expected.put(insertAfter(wire, "\"correlationId\":\"", "\\Q"), "invalid escape at ");
    expected.put(insertAfter(wire, "\"correlationId\":\"", secret + "\t"),
        "unescaped control character in string at ");

    for (Map.Entry<String, String> probe : expected.entrySet()) {
      String error = codec.decode(probe.getKey()).fold(ok -> "", failure -> failure);
      assertTrue(error.contains(probe.getValue()), error);
      for (String value : List.of("SECRET", "424242", "98765432109876543210", "\\Q", "Q")) {
        assertFalse(error.contains(value), error);
      }
    }
  }

  @Test
  @DisplayName("SL169: every decode error is cut to 256 characters without splitting a surrogate pair")
  void decodeErrorIsBounded() {
    // No parser message of 00.87.00 quotes more than a short token; the bound
    // is the second line for any message that would.
    String longMessage = "EventWireException: " + "x".repeat(10_000);
    assertEquals(EnvelopeWireCodec.MAX_ERROR_LENGTH, EnvelopeWireCodec.scrub(longMessage).length());
    assertEquals(256, EnvelopeWireCodec.MAX_ERROR_LENGTH);

    String emoji = new String(Character.toChars(0x1F600));
    String pairAtTheCut = "y".repeat(EnvelopeWireCodec.MAX_ERROR_LENGTH - 1) + emoji + "tail";
    String cut = EnvelopeWireCodec.scrub(pairAtTheCut);
    assertEquals(EnvelopeWireCodec.MAX_ERROR_LENGTH - 1, cut.length());
    assertFalse(Character.isHighSurrogate(cut.charAt(cut.length() - 1)));

    String shortMessage = "EventWireException: duplicate field in wire JSON at 1";
    assertEquals(shortMessage, EnvelopeWireCodec.scrub(shortMessage));
  }
}
