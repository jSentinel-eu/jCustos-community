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

import eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosStorage;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStorageFactory;
import eu.jsentinel.jcustos.persistence.eclipsestore.StorageDirectoryLock;

import java.io.IOException;
import java.nio.file.Path;

/**
 * The second process of the SB58 tests, started through {@link ChildJvm}. It opens a storage
 * through the public API and reports on standard output:
 *
 * <ul>
 *   <li>{@code CHILD OPENED} - the open succeeded,</li>
 *   <li>{@code CHILD REFUSED <message>} - the open threw an {@link IllegalStateException},</li>
 *   <li>{@code CHILD FAILED <exception>} - anything else went wrong,</li>
 *   <li>{@code CHILD HOLDING} - with {@code hold}: the storage stays open until the standard
 *       input ends (or the process is killed),</li>
 *   <li>{@code CHILD CLOSED} - the storage is closed again.</li>
 * </ul>
 *
 * <p>Usage: {@code <facade|pair|lock> <directory> [hold]}.</p>
 */
public final class StorageProcessMain {

  private StorageProcessMain() {
  }

  public static void main(String[] args) throws IOException {
    String mode = args[0];
    Path directory = Path.of(args[1]);
    boolean hold = args.length > 2 && "hold".equals(args[2]);
    AutoCloseable opened;
    try {
      opened = switch (mode) {
        case "facade" -> EclipseStoreJCustosStorage.openAt(directory);
        case "pair" -> JCustosStorageFactory.openAt(directory);
        case "lock" -> StorageDirectoryLock.acquire(directory);
        default -> throw new IllegalArgumentException("unknown mode " + mode);
      };
    } catch (IllegalStateException refused) {
      say("REFUSED " + refused.getMessage());
      System.exit(0);
      return;
    } catch (RuntimeException | Error failure) {
      say("FAILED " + failure);
      System.exit(1);
      return;
    }
    say("OPENED");
    if (hold) {
      say("HOLDING");
      while (System.in.read() >= 0) {
        // hold until the input ends
      }
    }
    try {
      opened.close();
      say("CLOSED");
    } catch (Exception closeFailure) {
      say("FAILED " + closeFailure);
      System.exit(1);
    }
    System.exit(0);
  }

  private static void say(String line) {
    System.out.println(ChildJvm.PREFIX + line);
    System.out.flush();
  }
}
