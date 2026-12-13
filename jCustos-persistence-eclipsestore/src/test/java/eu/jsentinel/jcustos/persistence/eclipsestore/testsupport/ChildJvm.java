/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.persistence.eclipsestore.testsupport;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * A second, real JVM process for the tests that need one (SB58: a lock between processes can
 * only be shown with two processes). It runs a {@code main} of the test class path with the
 * module flags of the running test JVM; its lines that start with {@value #PREFIX} are the
 * protocol, everything else (log output) is skipped.
 *
 * <p>No mocking: the child is a plain {@code java} process started through
 * {@link ProcessBuilder}.</p>
 */
public final class ChildJvm implements AutoCloseable {

  /** Start of every protocol line a child writes. */
  public static final String PREFIX = "CHILD ";

  private static final String END_OF_OUTPUT = "\u0000end-of-output";
  private static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(60);

  private final Process process;
  private final BlockingQueue<String> lines = new LinkedBlockingQueue<>();
  private final List<String> transcript = new ArrayList<>();

  private ChildJvm(Process process) {
    this.process = process;
    Thread reader = new Thread(this::pump, "child-jvm-output-" + process.pid());
    reader.setDaemon(true);
    reader.start();
  }

  /**
   * Starts {@code mainClass} in a new JVM.
   *
   * @param mainClass class with a {@code main(String[])} on the test class path
   * @param args      its arguments
   * @return the running child
   * @throws IOException when the process cannot be started
   */
  public static ChildJvm start(Class<?> mainClass, String... args) throws IOException {
    return start(System.getProperty("java.class.path"), mainClass, args);
  }

  /**
   * Starts {@code mainClass} in a new JVM with a class path of the caller's choice - for a child
   * that runs on released artefacts of an earlier version (ER07-B.3).
   *
   * @param classPath the class path of the child
   * @param mainClass class with a {@code main(String[])} on that class path
   * @param args      its arguments
   * @return the running child
   * @throws IOException when the process cannot be started
   */
  public static ChildJvm start(String classPath, Class<?> mainClass, String... args)
      throws IOException {
    List<String> command = new ArrayList<>();
    command.add(Path.of(System.getProperty("java.home"), "bin", "java").toString());
    for (String argument : ManagementFactory.getRuntimeMXBean().getInputArguments()) {
      if (argument.startsWith("--add-exports") || argument.startsWith("--add-opens")
          || argument.startsWith("--enable-native-access")) {
        command.add(argument);
      }
    }
    command.add("-cp");
    command.add(classPath);
    command.add(mainClass.getName());
    command.addAll(List.of(args));
    Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
    return new ChildJvm(process);
  }

  private void pump() {
    try (BufferedReader reader = new BufferedReader(
        new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
      String line;
      while ((line = reader.readLine()) != null) {
        synchronized (transcript) {
          transcript.add(line);
        }
        if (line.startsWith(PREFIX)) {
          lines.add(line.substring(PREFIX.length()));
        }
      }
    } catch (IOException ignored) {
      // the process is gone; the end marker below says so
    } finally {
      lines.add(END_OF_OUTPUT);
    }
  }

  /**
   * @return the next protocol line of the child, without {@value #PREFIX}
   * @throws AssertionError when the child ends or stays silent for a minute
   */
  public String nextLine() throws InterruptedException {
    String line = lines.poll(DEFAULT_TIMEOUT.toSeconds(), TimeUnit.SECONDS);
    if (line == null || END_OF_OUTPUT.equals(line)) {
      if (END_OF_OUTPUT.equals(line)) {
        lines.add(END_OF_OUTPUT);
      }
      throw new AssertionError("the child JVM gave no further protocol line; its output:\n"
          + transcript());
    }
    return line;
  }

  /** @return everything the child wrote so far */
  public String transcript() {
    synchronized (transcript) {
      return String.join("\n", transcript);
    }
  }

  /**
   * Waits for the child to end.
   *
   * @return its exit code
   */
  public int awaitExit() throws InterruptedException {
    if (!process.waitFor(DEFAULT_TIMEOUT.toSeconds(), TimeUnit.SECONDS)) {
      process.destroyForcibly().waitFor();
      throw new AssertionError("the child JVM did not end; its output:\n" + transcript());
    }
    return process.exitValue();
  }

  /** Ends the child the hard way - the operating system takes back what it held. */
  public void kill() throws InterruptedException {
    process.destroyForcibly().waitFor();
  }

  /** Asks a holding child to close what it holds and to end, by closing its input. */
  public void release() throws IOException {
    process.getOutputStream().close();
  }

  @Override
  public void close() throws InterruptedException {
    if (process.isAlive()) {
      try {
        release();
      } catch (IOException ignored) {
        // killed below
      }
      if (!process.waitFor(30, TimeUnit.SECONDS)) {
        kill();
      }
    }
  }
}
