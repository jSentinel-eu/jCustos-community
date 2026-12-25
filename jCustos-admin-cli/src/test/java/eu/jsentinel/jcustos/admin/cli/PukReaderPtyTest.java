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
package eu.jsentinel.jcustos.admin.cli;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * SC005 (00.87.00, CWE-549): the real {@link JCustosAdminCli#main(String[])} in a child JVM on a
 * pseudo-terminal, standard input and standard error on the terminal. With standard output
 * redirected to a file - {@code System.console()} is then {@code null} under JDK 26 - the typed
 * PUK must not appear in the transcript of the terminal, which is what the screen, the
 * scrollback and a session recording show; the command refuses before it reads anything. Without
 * the redirection the PUK is read without echo and reaches the service, as before.
 *
 * <p>The terminal is opened by a short Python driver ({@code python3 -I}, {@code pty.fork});
 * where {@code python3} is missing the test is skipped. The PUK is synthetic.</p>
 */
@DisplayName("SC005 - the emergency PUK on a real terminal")
@EnabledOnOs({OS.LINUX, OS.MAC})
class PukReaderPtyTest {

  private static final String SYNTHETIC_PUK = "SYNTHETIC-PUK-0000-1111";
  private static final long TIMEOUT_SECONDS = 120;

  /**
   * argv: java, classpath, transcript file, redirect file or "-", child arguments. Types the
   * PUK once the prompt appears, records everything the terminal shows and exits with the exit
   * code of the child.
   */
  private static final String DRIVER = """
      import os, pty, select, sys, time
      java, cp, transcript, redirect = sys.argv[1:5]
      child_args = sys.argv[5:]
      secret = os.environ["SC005_PUK"].encode()
      pid, fd = pty.fork()
      if pid == 0:
          if redirect != "-":
              f = os.open(redirect, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
              os.dup2(f, 1)
          os.execv(java, [java, "-cp", cp, "eu.jsentinel.jcustos.admin.cli.PtyCommandMain"]
                   + child_args)
      buf, sent, deadline = b"", False, time.time() + 100
      while time.time() < deadline:
          r, _, _ = select.select([fd], [], [], 0.1)
          if r:
              try:
                  d = os.read(fd, 4096)
              except OSError:
                  break
              if not d:
                  break
              buf += d
          if not sent and b"PUK of the emergency access" in buf:
              time.sleep(0.3)
              os.write(fd, secret + b"\\n")
              sent = True
      _, status = os.waitpid(pid, 0)
      with open(transcript, "wb") as out:
          out.write(buf)
      sys.exit(os.waitstatus_to_exitcode(status))
      """;

  @TempDir
  Path work;

  record Run(int exit, String transcript) {
  }

  private Run run(boolean redirectStdout) throws IOException, InterruptedException {
    Path python = Path.of("/usr/bin/python3");
    if (!Files.isExecutable(python)) {
      python = Path.of("/usr/local/bin/python3");
    }
    assumeTrue(Files.isExecutable(python), "python3 is needed to open a pseudo-terminal");
    Path driver = work.resolve("pty-drive.py");
    if (!Files.exists(driver)) {
      Files.writeString(driver, DRIVER, StandardCharsets.UTF_8);
    }
    Path transcript = work.resolve("transcript-" + redirectStdout + ".txt");
    Path redirected = work.resolve("stdout-" + redirectStdout + ".txt");
    Path data = work.resolve("data-" + redirectStdout);
    String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
    List<String> command = new ArrayList<>(List.of(python.toString(), "-I", driver.toString(),
        java, System.getProperty("java.class.path"), transcript.toString(),
        redirectStdout ? redirected.toString() : "-", data.toString(),
        JCustosAdminCli.COMMAND_ENROLMENT, "--account", "root"));
    ProcessBuilder builder = new ProcessBuilder(command).redirectErrorStream(true)
        .redirectOutput(work.resolve("driver-" + redirectStdout + ".log").toFile());
    builder.environment().put("SC005_PUK", SYNTHETIC_PUK);
    Process process = builder.start();
    if (!process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
      process.destroyForcibly();
      throw new AssertionError("the pseudo-terminal run did not end");
    }
    assumeTrue(Files.exists(transcript), () -> "the driver could not run: "
        + readQuietly(work.resolve("driver-" + redirectStdout + ".log")));
    return new Run(process.exitValue(),
        Files.readString(transcript, StandardCharsets.UTF_8).replace("\r", ""));
  }

  private static String readQuietly(Path file) {
    try {
      return Files.readString(file, StandardCharsets.UTF_8);
    } catch (IOException unreadable) {
      return unreadable.getClass().getName();
    }
  }

  @Test
  @DisplayName("standard output redirected: refused, and the PUK never appears on the terminal")
  void redirectedStandardOutput() throws IOException, InterruptedException {
    Run run = run(true);
    assertFalse(run.transcript().contains(SYNTHETIC_PUK), run.transcript());
    assertEquals(JCustosAdminCli.EXIT_USAGE, run.exit(), run.transcript());
    assertTrue(run.transcript().contains("no terminal for a hidden prompt"), run.transcript());
  }

  @Test
  @DisplayName("standard output on the terminal: read without echo and handed to the service")
  void standardOutputOnTheTerminal() throws IOException, InterruptedException {
    Run run = run(false);
    assertTrue(run.transcript().contains("PUK of the emergency access"), run.transcript());
    assertFalse(run.transcript().contains(SYNTHETIC_PUK), run.transcript());
    // no PUK is set up in the fresh data directory: the service refuses, after the read
    assertEquals(JCustosAdminCli.EXIT_REFUSED, run.exit(), run.transcript());
    assertTrue(run.transcript().contains("emergency/"), run.transcript());
  }
}
