/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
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
package eu.jsentinel.jcustos.credential.password.pepper;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * The PKCS#11 token that {@link SoftHsmPkcs11PepperTest} runs against (PIT85.1): resolved once
 * per JVM, so that the SoftHSM tests also run inside a PIT minion, which receives neither the
 * Maven command line's system properties nor a prepared token.
 *
 * <ol>
 *   <li><strong>Configured token.</strong> When {@code jcustos.test.pkcs11.library} (or
 *   {@code JCUSTOS_TEST_PKCS11_LIBRARY}) names a library, that token is used as before 00.86.00:
 *   the PIN comes from {@code jcustos.test.pkcs11.pin} ({@code JCUSTOS_TEST_PKCS11_PIN}), the
 *   slot from {@code jcustos.test.pkcs11.slotIndex} ({@code JCUSTOS_TEST_PKCS11_SLOT_INDEX},
 *   default {@code 0}), and SoftHSM reads the {@code SOFTHSM2_CONF} of the environment.</li>
 *   <li><strong>Own SoftHSM token.</strong> Otherwise, when SoftHSM 2 is installed at one of the
 *   usual places (Homebrew, {@code /usr/local}, the Debian/Ubuntu and Fedora package paths),
 *   a fresh token is created in a temporary directory: a {@code softhsm2.conf} whose token
 *   directory lies beside it, a token initialised with {@code softhsm2-util} under a random PIN
 *   and SO PIN, and {@code SOFTHSM2_CONF} pointed at that configuration — for
 *   {@code softhsm2-util} through its process environment, and for the library that
 *   {@code SunPKCS11} loads into this JVM with {@code setenv(3)} through the foreign function
 *   API, before the library is initialised. No shared or system token directory is touched;
 *   the directory is deleted when the JVM exits. A JVM that is halted instead (PIT ends its
 *   minions that way) leaves its directory behind; such directories older than a day are
 *   deleted when the next token is created. {@code -Djcustos.test.pkcs11.provision=false}
 *   (or {@code JCUSTOS_TEST_PKCS11_PROVISION=false}) turns this off.</li>
 *   <li>Otherwise the tests are skipped with the reason {@link #skipReason()}.</li>
 * </ol>
 *
 * <p>When SoftHSM is installed but the token cannot be created, the tests fail with that cause
 * ({@link #requireNoFailure()}) rather than being skipped, so that a broken set-up does not pass
 * as an absent one.</p>
 *
 * <p>SoftHSM reads {@code SOFTHSM2_CONF} when the library is initialised, which
 * {@code SunPKCS11} does once per library and JVM; this class therefore decides once and is the
 * only code of the test suite that loads the SoftHSM library.</p>
 */
final class SoftHsmToken {

  /** Where SoftHSM 2 installs its PKCS#11 library: Homebrew, /usr/local, Debian, Fedora. */
  private static final List<String> LIBRARIES = List.of(
      "/opt/homebrew/lib/softhsm/libsofthsm2.so",
      "/usr/local/lib/softhsm/libsofthsm2.so",
      "/usr/lib/softhsm/libsofthsm2.so",
      "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
      "/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so",
      "/usr/lib64/pkcs11/libsofthsm2.so");
  /** Where its command line tool lies, in the same order. */
  private static final List<String> UTILITIES = List.of(
      "/opt/homebrew/bin/softhsm2-util",
      "/usr/local/bin/softhsm2-util",
      "/usr/bin/softhsm2-util");
  private static final String CONF_VARIABLE = "SOFTHSM2_CONF";
  private static final Pattern REASSIGNED = Pattern.compile("reassigned to slot (\\d+)");
  private static final long INIT_TIMEOUT_SECONDS = 60;
  private static final String DIRECTORY_PREFIX = "jcustos-softhsm-";
  /** A token directory this old belongs to a JVM that was halted, not to a running one. */
  private static final java.time.Duration STALE_AFTER = java.time.Duration.ofDays(1);

  private static final SoftHsmToken INSTANCE = resolve();

  private final String library;
  private final String slotLine;
  private final char[] pin;
  private final String origin;
  private final String skipReason;
  private final IllegalStateException failure;

  private SoftHsmToken(String library, String slotLine, char[] pin, String origin,
                       String skipReason, IllegalStateException failure) {
    this.library = library;
    this.slotLine = slotLine;
    this.pin = pin;
    this.origin = origin;
    this.skipReason = skipReason;
    this.failure = failure;
  }

  /** @return the token of this JVM, resolved on first use */
  static SoftHsmToken get() {
    return INSTANCE;
  }

  /**
   * Throws the cause when SoftHSM is installed but no token could be created in a temporary
   * directory.
   *
   * @throws IllegalStateException with that cause
   */
  void requireNoFailure() {
    if (failure != null) {
      throw new IllegalStateException(failure.getMessage(), failure);
    }
  }

  /** @return whether a token is available; otherwise see {@link #skipReason()} */
  boolean available() {
    return skipReason == null && failure == null;
  }

  /** @return why no token is available, or {@code null} when one is */
  String skipReason() {
    return skipReason;
  }

  /** @return a copy of the user PIN of the token */
  char[] pin() {
    return pin.clone();
  }

  /** @return where the token comes from: configured, or created in a temporary directory */
  String origin() {
    return origin;
  }

  /**
   * A {@code SunPKCS11} configuration for this token under the provider name
   * {@code SunPKCS11-<name>}, whose secret keys are imported with the given attributes.
   *
   * @param name        the configuration name
   * @param sensitive   the value of {@code CKA_SENSITIVE} for imported secret keys
   * @param extractable the value of {@code CKA_EXTRACTABLE} for imported secret keys
   * @return the configuration text for {@code Provider.configure(String)} ({@code --} prefix)
   */
  String providerConfig(String name, boolean sensitive, boolean extractable) {
    return "--name=" + name + "\n"
        + "library=" + library + "\n"
        + slotLine + "\n"
        + "attributes(*,CKO_SECRET_KEY,*) = {\n"
        + "  CKA_SENSITIVE = " + sensitive + "\n"
        + "  CKA_EXTRACTABLE = " + extractable + "\n"
        + "}\n";
  }

  private static String setting(String property, String environment) {
    String value = System.getProperty(property);
    if (value == null || value.isBlank()) {
      value = System.getenv(environment);
    }
    return value == null || value.isBlank() ? null : value;
  }

  private static SoftHsmToken skipped(String reason) {
    return new SoftHsmToken(null, null, new char[0], null, reason, null);
  }

  private static SoftHsmToken resolve() {
    String configured = setting("jcustos.test.pkcs11.library", "JCUSTOS_TEST_PKCS11_LIBRARY");
    if (configured != null) {
      return configuredToken(configured);
    }
    if ("false".equalsIgnoreCase(
        setting("jcustos.test.pkcs11.provision", "JCUSTOS_TEST_PKCS11_PROVISION"))) {
      return skipped("no PKCS#11 library configured (jcustos.test.pkcs11.library) and creating"
          + " a SoftHSM token is turned off (jcustos.test.pkcs11.provision=false)");
    }
    String library = firstFile(LIBRARIES);
    String utility = firstFile(UTILITIES);
    if (library == null || utility == null) {
      return skipped("no PKCS#11 library configured (jcustos.test.pkcs11.library /"
          + " JCUSTOS_TEST_PKCS11_LIBRARY) and no SoftHSM 2 installation found (library "
          + LIBRARIES + ", softhsm2-util " + UTILITIES + ")");
    }
    try {
      return provisionedToken(library, utility);
    } catch (IOException | RuntimeException failed) {
      return failed(new IllegalStateException("SoftHSM 2 is installed (" + library + "), but no"
          + " test token could be created in a temporary directory: " + failed.getMessage(),
          failed));
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
      return failed(new IllegalStateException("interrupted while creating the SoftHSM test"
          + " token", interrupted));
    }
  }

  private static SoftHsmToken failed(IllegalStateException failure) {
    return new SoftHsmToken(null, null, new char[0], null, null, failure);
  }

  private static SoftHsmToken configuredToken(String library) {
    if (!Files.isRegularFile(Path.of(library))) {
      return skipped("PKCS#11 library not found: " + library);
    }
    String pin = setting("jcustos.test.pkcs11.pin", "JCUSTOS_TEST_PKCS11_PIN");
    if (pin == null) {
      return skipped("no token PIN configured (jcustos.test.pkcs11.pin /"
          + " JCUSTOS_TEST_PKCS11_PIN)");
    }
    String slotIndex = setting("jcustos.test.pkcs11.slotIndex", "JCUSTOS_TEST_PKCS11_SLOT_INDEX");
    int index = slotIndex == null ? 0 : Integer.parseInt(slotIndex);
    return new SoftHsmToken(library, "slotListIndex=" + index, pin.toCharArray(),
        "configured token in " + library, null, null);
  }

  private static String firstFile(List<String> candidates) {
    return candidates.stream().filter(path -> Files.isRegularFile(Path.of(path))).findFirst()
        .orElse(null);
  }

  /**
   * Creates a token in a new temporary directory and points this process's
   * {@code SOFTHSM2_CONF} at its configuration.
   */
  private static SoftHsmToken provisionedToken(String library, String utility)
      throws IOException, InterruptedException {
    deleteStaleDirectories();
    // createTempDirectory grants the owner alone access on POSIX file systems
    Path directory = Files.createTempDirectory(DIRECTORY_PREFIX);
    Runtime.getRuntime().addShutdownHook(new Thread(() -> deleteTree(directory),
        "jcustos-softhsm-cleanup"));
    Path tokens = Files.createDirectory(directory.resolve("tokens"));
    Path conf = directory.resolve("softhsm2.conf");
    Files.writeString(conf, "directories.tokendir = " + tokens + "\n"
        + "objectstore.backend = file\n"
        + "log.level = ERROR\n"
        + "slots.removable = false\n", StandardCharsets.US_ASCII);

    String pin = randomDigits(8);
    String soPin = randomDigits(8);
    ProcessBuilder init = new ProcessBuilder(utility, "--init-token", "--free", "--label",
        "jcustos-pit85", "--pin", pin, "--so-pin", soPin)
        .redirectErrorStream(true);
    init.environment().put(CONF_VARIABLE, conf.toString());
    Process process = init.start();
    String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    if (!process.waitFor(INIT_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
      process.destroyForcibly();
      throw new IllegalStateException("softhsm2-util --init-token did not finish within "
          + INIT_TIMEOUT_SECONDS + " s");
    }
    Matcher slot = REASSIGNED.matcher(output);
    if (process.exitValue() != 0 || !slot.find()) {
      throw new IllegalStateException("softhsm2-util --init-token failed (exit "
          + process.exitValue() + "): " + output.strip());
    }
    setNativeEnvironment(CONF_VARIABLE, conf.toString());
    return new SoftHsmToken(library, "slot=" + slot.group(1), pin.toCharArray(),
        "SoftHSM token created in " + directory, null, null);
  }

  private static String randomDigits(int length) {
    SecureRandom random = new SecureRandom();
    StringBuilder digits = new StringBuilder(length);
    for (int i = 0; i < length; i++) {
      digits.append((char) ('0' + random.nextInt(10)));
    }
    return digits.toString();
  }

  /**
   * {@code setenv(name, value, 1)} of the C library, so that a native library loaded later in
   * this JVM sees the value; {@link System#getenv()} keeps the environment it read at start-up.
   */
  private static void setNativeEnvironment(String name, String value) {
    Linker linker = Linker.nativeLinker();
    MemorySegment setenv = linker.defaultLookup().find("setenv")
        .orElseThrow(() -> new IllegalStateException("the C library offers no setenv"));
    MethodHandle handle = linker.downcallHandle(setenv, FunctionDescriptor.of(
        ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
    try (Arena arena = Arena.ofConfined()) {
      // setenv copies both strings, so the arena may free them afterwards
      int result = (int) handle.invokeExact(arena.allocateFrom(name), arena.allocateFrom(value),
          1);
      if (result != 0) {
        throw new IllegalStateException("setenv(" + name + ") failed with " + result);
      }
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw new IllegalStateException("setenv(" + name + ") failed", failure);
    }
  }

  /** Deletes the token directories that halted JVMs left behind, older than a day. */
  private static void deleteStaleDirectories() throws IOException {
    java.nio.file.attribute.FileTime limit = java.nio.file.attribute.FileTime.from(
        java.time.Instant.now().minus(STALE_AFTER));
    Path temporary = Path.of(System.getProperty("java.io.tmpdir"));
    try (Stream<Path> entries = Files.list(temporary)) {
      for (Path entry : entries.toList()) {
        if (entry.getFileName().toString().startsWith(DIRECTORY_PREFIX)
            && Files.isDirectory(entry, java.nio.file.LinkOption.NOFOLLOW_LINKS)
            && Files.getLastModifiedTime(entry, java.nio.file.LinkOption.NOFOLLOW_LINKS)
                .compareTo(limit) < 0) {
          deleteTree(entry);
        }
      }
    }
  }

  private static void deleteTree(Path directory) {
    try (Stream<Path> paths = Files.walk(directory)) {
      paths.sorted(Comparator.reverseOrder()).forEach(path -> {
        try {
          Files.deleteIfExists(path);
        } catch (IOException ignored) {
          // best effort at JVM exit; the directory lies below the temporary directory
        }
      });
    } catch (IOException ignored) {
      // best effort at JVM exit
    }
  }
}
