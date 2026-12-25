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
package eu.jsentinel.jcustos.dx.internal;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapExtension;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.ServiceConfigurationError;
import java.util.ServiceLoader;
import java.util.Set;

/**
 * SA12-2-D1: discovers the {@link JCustosBootstrapExtension}s and calls them
 * for one {@code install()}. Every adapter bootstrap reaches this through
 * {@link AbstractJCustosBootstrap#applyBootstrapExtensions}, right before its
 * {@code STRICT} gate.
 *
 * <p>Extensions are looked up through the thread context class loader and
 * through the class loader of jCustos itself, so that neither loader alone
 * decides whether an edition takes part; a class found through both is called
 * once.
 *
 * @since 00.85.00
 */
final class BootstrapExtensions {

  private BootstrapExtensions() {
  }

  /**
   * Discovers the extensions and applies them.
   *
   * @param mode     the mode of the installing bootstrap
   * @param warnings the findings so far; extended in place
   * @throws JCustosBootstrapException when an extension refuses the start
   */
  static void apply(JCustosBootstrapMode mode, List<JCustosBootstrapWarning> warnings) {
    List<ClassLoader> loaders = new ArrayList<>(2);
    ClassLoader context = Thread.currentThread().getContextClassLoader();
    if (context != null) {
      loaders.add(context);
    }
    ClassLoader own = BootstrapExtensions.class.getClassLoader();
    if (own != null && own != context) {
      loaders.add(own);
    }
    apply(mode, warnings, discover(loaders, mode, warnings));
  }

  /**
   * Applies the given extensions, in the order of their ids.
   *
   * @param mode       the mode of the installing bootstrap
   * @param warnings   the findings so far; extended in place
   * @param extensions the extensions to call
   * @throws JCustosBootstrapException when an extension refuses the start
   */
  static void apply(JCustosBootstrapMode mode, List<JCustosBootstrapWarning> warnings,
      List<? extends JCustosBootstrapExtension> extensions) {
    Objects.requireNonNull(mode, "mode");
    Objects.requireNonNull(warnings, "warnings");
    List<JCustosBootstrapExtension> ordered = new ArrayList<>(extensions);
    ordered.sort(Comparator.comparing(BootstrapExtensions::safeId));

    boolean refused = false;
    for (JCustosBootstrapExtension extension : ordered) {
      String id = safeId(extension);
      List<JCustosBootstrapWarning> findings;
      boolean refusal;
      try {
        Result<List<JCustosBootstrapWarning>, List<JCustosBootstrapWarning>> result =
            extension.onInstall(new JCustosBootstrapExtension.Context(mode, warnings));
        if (result == null) {
          failed(id, "it returned no result", mode).ifPresent(warnings::add);
          continue;
        }
        refusal = result.isFailure();
        findings = result.fold(List::copyOf, List::copyOf);
      } catch (RuntimeException | LinkageError failure) {
        // Only the class name: the message of a failure may quote anything.
        failed(id, "it threw " + failure.getClass().getName(), mode)
            .ifPresent(warnings::add);
        continue;
      }
      if (refusal) {
        refused = true;
        warnings.addAll(findings.isEmpty() ? refusedWithoutReason(id, mode) : findings);
      } else {
        warnings.addAll(findings);
      }
    }
    if (refused) {
      throw new JCustosBootstrapException(warnings);
    }
  }

  static List<JCustosBootstrapExtension> discover(
      List<ClassLoader> loaders, JCustosBootstrapMode mode,
      List<JCustosBootstrapWarning> warnings) {
    Map<Class<?>, JCustosBootstrapExtension> found = new LinkedHashMap<>();
    Set<String> reported = new LinkedHashSet<>();
    for (ClassLoader loader : loaders) {
      drain(ServiceLoader.load(JCustosBootstrapExtension.class, loader).iterator(),
          found, reported, mode, warnings);
    }
    return new ArrayList<>(found.values());
  }

  /**
   * One broken registration must not hide the healthy ones behind it; the JDK
   * iterator consumes the broken entry before it throws. The same failure twice
   * means the iterator does not advance, and the drain stops. A failure seen
   * through both class loaders is reported once.
   */
  private static void drain(Iterator<JCustosBootstrapExtension> source,
      Map<Class<?>, JCustosBootstrapExtension> found, Set<String> reported,
      JCustosBootstrapMode mode, List<JCustosBootstrapWarning> warnings) {
    Set<String> seenFailures = new LinkedHashSet<>();
    while (true) {
      try {
        if (!source.hasNext()) {
          return;
        }
        JCustosBootstrapExtension extension = source.next();
        found.putIfAbsent(extension.getClass(), extension);
      } catch (ServiceConfigurationError | LinkageError failure) {
        String message = String.valueOf(failure.getMessage());
        if (!seenFailures.add(message)) {
          return;
        }
        if (reported.add(message)) {
          FindingCode.EXTENSION_LOAD_FAILURE.warningIn(mode,
              "A bootstrap extension could not be loaded: "
                  + LogFieldScrubber.scrubMessage(message),
              "Correct or remove the META-INF/services/"
                  + JCustosBootstrapExtension.class.getName()
                  + " entry, and check that the class path of the application is complete.")
              .ifPresent(warnings::add);
        }
      }
    }
  }

  /** A failing extension is an error where the deployment counts, a warning elsewhere. */
  private static Optional<JCustosBootstrapWarning> failed(
      String id, String what, JCustosBootstrapMode mode) {
    return FindingCode.EXTENSION_FAILED.warningIn(mode,
        "The bootstrap extension " + id + " failed: " + what + ".",
        "Report this to the supplier of the extension; an extension must answer with a "
            + "result and must not throw.");
  }

  private static List<JCustosBootstrapWarning> refusedWithoutReason(
      String id, JCustosBootstrapMode mode) {
    return FindingCode.EXTENSION_REFUSED.warningIn(mode,
        "The bootstrap extension " + id + " refused the start.",
        "Consult the documentation of the extension.").stream().toList();
  }

  /** An id that throws or is {@code null} must not break the ordering or the findings. */
  private static String safeId(JCustosBootstrapExtension extension) {
    String id;
    try {
      id = extension.id();
    } catch (RuntimeException | LinkageError e) {
      id = null;
    }
    return LogFieldScrubber.scrub(id == null ? extension.getClass().getName() : id);
  }
}
