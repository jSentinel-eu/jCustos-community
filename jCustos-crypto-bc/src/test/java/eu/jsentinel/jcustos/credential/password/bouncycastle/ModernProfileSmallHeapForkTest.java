/*-
 * #%L
 * Security Crypto — BouncyCastle
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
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
package eu.jsentinel.jcustos.credential.password.bouncycastle;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB21 (CWE-400, CWE-770) under real conditions: a forked JVM with a
 * 512&nbsp;MiB heap runs the default wiring of
 * {@link BouncyCastleHashingServices#modern()} and fires sixteen concurrent
 * unknown-user verifications (64&nbsp;MiB Argon2id each). Until 00.84.30 the
 * limiter admitted all sixteen and up to nine of them died with an
 * {@code OutOfMemoryError}; now the default memory budget (half of the heap)
 * runs three at a time and sheds the rest.
 */
@DisplayName("SB21 - the modern profile survives a login burst on a 512 MiB heap")
class ModernProfileSmallHeapForkTest {

  private static final Pattern SUMMARY = Pattern.compile(
      "answered=(\\d+) shed=(\\d+) oom=(\\d+) other=(\\d+)");

  @Test
  @DisplayName("SB21: 16 concurrent verifyAgainstNothing on -Xmx512m - no OutOfMemoryError, at least three answered, the rest shed")
  void sixteenConcurrentDummyRunsOnSmallHeap() throws Exception {
    Path java = Path.of(System.getProperty("java.home"), "bin", "java");
    Process process = new ProcessBuilder(List.of(
        java.toString(), "-Xmx512m",
        "-cp", System.getProperty("java.class.path"),
        ModernProfileLoadMain.class.getName(), "16"))
        .redirectErrorStream(true)
        .start();
    byte[] output = process.getInputStream().readAllBytes();
    assertTrue(process.waitFor(120, TimeUnit.SECONDS), "the forked JVM finishes");
    String text = new String(output, StandardCharsets.UTF_8);

    assertEquals(0, process.exitValue(), "exit code 0, output:\n" + text);
    assertFalse(text.contains("OutOfMemoryError"), "no OutOfMemoryError, output:\n" + text);
    Matcher summary = SUMMARY.matcher(text);
    assertTrue(summary.find(), "summary line, output:\n" + text);
    int answered = Integer.parseInt(summary.group(1));
    int shed = Integer.parseInt(summary.group(2));
    assertTrue(answered >= 3, "at least three runs answered: " + text);
    assertEquals(16, answered + shed, "every other run was shed: " + text);
    assertEquals("0", summary.group(3));
    assertEquals("0", summary.group(4));
  }
}
