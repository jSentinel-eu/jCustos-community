package eu.jsentinel.jcustos.events.bus;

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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * RF09: with SB53 (00.84.30) the event-bus guide claimed that the shipped SIEM
 * tap queues internally, and the class Javadoc of {@link DefaultJCustosEventBus}
 * listed it among the taps that hand off. {@code SiemEventExporter} writes and
 * flushes synchronously on the publish thread under one lock shared by all
 * tenants. Every documentation passage that claims taps queue internally and
 * names the SIEM tap has to say that it writes synchronously, the guide has to
 * mention the shared lock stripe, and the Javadoc's hand-off sentence must not
 * count the SIEM tap among the taps that hand off. A passage that names the
 * OpenTelemetry tap must make its queuing conditional on the host's SDK set-up
 * ({@code BatchLogRecordProcessor} queues, {@code SimpleLogRecordProcessor}
 * exports on the publish thread).
 */
@DisplayName("RF09 - the documentation does not count the SIEM tap among the queuing taps")
class EnvelopeTapHandOffDocumentationTest {

  private static final String QUEUE_CLAIM = "queue internally";
  private static final Pattern PARAGRAPH_BREAK = Pattern.compile("\\R\\s*\\R");
  private static final Pattern SIEM = Pattern.compile("SIEM|Siem");
  private static final Pattern OPEN_TELEMETRY = Pattern.compile("OpenTelemetry");

  private static Path moduleDir() {
    return Path.of(System.getProperty("basedir", ".")).toAbsolutePath();
  }

  @Test
  @DisplayName("queue claims in docs/ say the SIEM tap writes synchronously and OpenTelemetry queues only when batched")
  void queueClaimsDoNotIncludeTheSiemTap() throws IOException {
    Path docs = moduleDir().getParent().resolve("docs");
    assumeTrue(Files.isDirectory(docs), "the documentation is not part of this checkout");

    List<String> misleading = new ArrayList<>();
    int claims = 0;
    boolean stripeMentioned = false;
    try (Stream<Path> files = Files.walk(docs)) {
      for (Path file : files.filter(f -> f.toString().endsWith(".md")).toList()) {
        String text = Files.readString(file, StandardCharsets.UTF_8);
        for (String paragraph : PARAGRAPH_BREAK.split(text)) {
          String flat = paragraph.replaceAll("\\s+", " ");
          if (!flat.toLowerCase(Locale.ROOT).contains(QUEUE_CLAIM)) {
            continue;
          }
          claims++;
          stripeMentioned |= flat.contains("stripe");
          if (SIEM.matcher(flat).find()
              && !(flat.contains("SiemEventExporter") && flat.contains("synchronously"))) {
            misleading.add(docs.relativize(file) + ": " + flat);
          }
          // Whether the OpenTelemetry tap queues depends on the host's SDK set-up.
          if (OPEN_TELEMETRY.matcher(flat).find()
              && !(flat.contains("BatchLogRecordProcessor")
                   && flat.contains("SimpleLogRecordProcessor"))) {
            misleading.add(docs.relativize(file) + ": " + flat);
          }
        }
      }
    }
    assertTrue(misleading.isEmpty(),
        "queue claims that count the SIEM tap as queuing, or the OpenTelemetry tap"
            + " as queuing regardless of the SDK set-up:\n" + String.join("\n", misleading));
    assertTrue(claims > 0, "sanity: the event-bus guide speaks of taps that queue internally");
    assertTrue(stripeMentioned,
        "the hand-off rule names the tenants that share a lock stripe");
  }

  @Test
  @DisplayName("the bus Javadoc does not list the SIEM tap among the taps that hand off")
  void javadocHandOffSentenceExcludesTheSiemTap() throws IOException {
    Path source = moduleDir().resolve(
        "src/main/java/eu/jsentinel/jcustos/events/bus/DefaultJCustosEventBus.java");
    assumeTrue(Files.isRegularFile(source), "the sources are not part of this checkout");

    String javadoc = Files.readAllLines(source, StandardCharsets.UTF_8).stream()
        .map(String::strip)
        .filter(line -> line.startsWith("*"))
        .map(line -> line.replaceFirst("^\\*+/?\\s?", ""))
        .collect(Collectors.joining(" "));
    int start = javadoc.indexOf("fast or hand off");
    assertTrue(start >= 0, "sanity: the Javadoc states the hand-off rule");
    int end = javadoc.indexOf(". ", start);
    String sentence = javadoc.substring(start, end < 0 ? javadoc.length() : end);

    assertFalse(SIEM.matcher(sentence).find(),
        "the hand-off sentence counts the SIEM tap as handing off: " + sentence);
    assertTrue(javadoc.contains("SiemEventExporter") && javadoc.contains("synchronously"),
        "the Javadoc says that the SIEM exporter writes synchronously");
  }
}
