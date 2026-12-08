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

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.lang.annotation.Annotation;
import java.lang.reflect.Method;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Reads the generated-wrappers index emitted by {@code jCustos-processor}
 * into a {@link JCustosProcessorReport}. The index lives at
 * {@code META-INF/jcustos/generated-wrappers.idx} on the
 * classpath; each non-blank, non-comment line follows the format:
 *
 * <pre>
 *   sourceFqn:generatedFqn:processor:proxyBuilderVersion:method1,method2,...
 * </pre>
 *
 * <p>The reader does NOT scan arbitrary classes. The processor owns the
 * authoritative view; the reader merely surfaces it.
 * <p>The reader path shipped in V00.72; the corresponding writer in
 * {@code jCustos-processor} shipped in V00.73. The reader returns an empty
 * report when no index file is on the classpath (e.g. a module that does not
 * use the processor, or a hand-authored index).
 *
 * <p><strong>SB44 (CWE-862, CWE-636).</strong> A class that can be loaded under the
 * indexed name is not proof of a guard: a hand-written or left-over class of that name,
 * or a stale wrapper of an earlier build, loads just as well and lacks the guards. Since
 * 00.84.30 the reader checks every {@code secured} row further. The wrapper has to carry
 * the {@code @GeneratedByProxyBuilder} marker of {@code jCustos-processor} for the indexed
 * source class, otherwise {@code processor/wrapper-not-generated} is reported; and it has
 * to declare every method the row lists as guarded, otherwise
 * {@code processor/wrapper-missing-guarded-methods} is reported. A wrapper with a valid
 * marker may carry any name ({@code @ProxyName}, suffix), so the naming convention
 * {@code <Source>Secured} is checked only for a wrapper without one.
 *
 * @since 00.72.00
 */
final class WrapperIndexReader {

  static final String RESOURCE_PATH = WrapperIndexFormat.RESOURCE_PATH;

  private WrapperIndexReader() {
  }

  /**
   * @return the merged processor report from every visible index file
   *         on the given class loader.
   */
  static JCustosProcessorReport read(ClassLoader cl) {
    if (cl == null) {
      return JCustosProcessorReport.empty();
    }

    List<GeneratedJCustosWrapper> wrappers = new ArrayList<>();
    List<ProcessorWarning> warnings = new ArrayList<>();
    Set<String> seenKeys = new LinkedHashSet<>();

    Enumeration<URL> indexResources;
    try {
      indexResources = cl.getResources(WrapperIndexFormat.RESOURCE_PATH);
    } catch (IOException io) {
      warnings.add(new ProcessorWarning(
          "processor/index-malformed",
          "Failed to enumerate generated-wrappers.idx: " + io.getMessage(),
          "Inspect the jCustos-processor build configuration."));
      return new JCustosProcessorReport(wrappers, warnings);
    }

    while (indexResources.hasMoreElements()) {
      URL url = indexResources.nextElement();
      try (InputStream in = url.openStream();
           BufferedReader r = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
        String line;
        while ((line = r.readLine()) != null) {
          if (line.isBlank() || line.startsWith("#")) {
            continue;
          }
          parseLine(line.trim(), wrappers, warnings, seenKeys, cl, url.toString());
        }
      } catch (IOException io) {
        warnings.add(new ProcessorWarning(
            "processor/index-malformed",
            "Failed to read " + url + ": " + io.getMessage(),
            "Inspect the jCustos-processor build configuration."));
      }
    }
    return new JCustosProcessorReport(wrappers, warnings);
  }

  private static void parseLine(String line,
                                List<GeneratedJCustosWrapper> wrappers,
                                List<ProcessorWarning> warnings,
                                Set<String> seenKeys,
                                ClassLoader cl,
                                String sourceUrl) {
    // sourceFqn:generatedFqn:processor:proxyBuilderVersion:method1,method2,...[:kind]
    // V00.74 added the optional sixth field `kind` (`secured` / `propagating`).
    // V00.73 lines without the sixth field default to SECURED.
    String[] parts = line.split(WrapperIndexFormat.FIELD_SEPARATOR, 6);
    if (parts.length < 5) {
      warnings.add(new ProcessorWarning(
          "processor/index-malformed",
          "Malformed index line in " + sourceUrl + ": " + line,
          "Each entry must have at least 5 colon-separated fields."));
      return;
    }
    String sourceFqn = parts[0].trim();
    String generatedFqn = parts[1].trim();
    String processor = parts[2].trim();
    String version = parts[3].trim();
    List<String> methods = parts[4].isBlank()
        ? Collections.emptyList()
        : new ArrayList<>(Arrays.asList(parts[4].split(WrapperIndexFormat.METHOD_SEPARATOR)));
    methods.replaceAll(String::trim);
    GeneratedJCustosWrapper.Kind kind = parseKind(parts, sourceUrl, line, warnings);

    String key = sourceFqn + "|" + generatedFqn;
    if (!seenKeys.add(key)) {
      return; // deterministic dedup
    }

    Class<?> sourceType = loadOrNull(cl, sourceFqn, warnings);
    Class<?> generatedType = loadOrNull(cl, generatedFqn, warnings);

    if (sourceType == null) {
      warnings.add(new ProcessorWarning(
          "secured-without-wrapper",
          "Indexed source type not loadable: " + sourceFqn,
          fixSnippet()));
      return;
    }
    if (generatedType == null) {
      warnings.add(new ProcessorWarning(
          "processor/wrapper-not-loadable",
          "Indexed wrapper type not loadable: " + generatedFqn
              + " (source: " + sourceFqn + ")",
          fixSnippet()));
      return;
    }

    boolean generatedForSource = kind == GeneratedJCustosWrapper.Kind.SECURED
        && verifySecuredWrapper(sourceType, generatedType, methods, warnings);

    String expectedSuffix = kind == GeneratedJCustosWrapper.Kind.PROPAGATING
        ? "Propagating" : "Secured";
    String expectedWrapperFqn = sourceFqn + expectedSuffix;
    if (!generatedForSource && !expectedWrapperFqn.equals(generatedFqn)) {
      warnings.add(new ProcessorWarning(
          "secured-without-wrapper",
          "Indexed wrapper " + generatedFqn + " does not match the expected "
              + expectedWrapperFqn + " for source " + sourceFqn,
          fixSnippet()));
    }

    wrappers.add(new GeneratedJCustosWrapper(
        sourceType, generatedType, processor, version, methods, kind));
  }

  /**
   * SB44 (CWE-862, CWE-636): checks that the class loaded under the indexed wrapper name is
   * the wrapper {@code jCustos-processor} generated for {@code sourceType} and that it declares
   * every method the row lists as guarded. A hand-written or left-over class of that name,
   * or a stale wrapper of an earlier build, would otherwise count as a guard.
   *
   * @return {@code true} when the wrapper carries the marker of {@code jCustos-processor}
   *         for {@code sourceType}
   */
  private static boolean verifySecuredWrapper(Class<?> sourceType,
                                              Class<?> generatedType,
                                              List<String> methods,
                                              List<ProcessorWarning> warnings) {
    String markedSource = markedSourceClass(generatedType);
    boolean generatedForSource = sourceType.getName().equals(markedSource);
    if (!generatedForSource) {
      warnings.add(new ProcessorWarning(
          "processor/wrapper-not-generated",
          "Indexed wrapper " + generatedType.getName() + " (source: " + sourceType.getName()
              + ") was not generated by jCustos-processor for that source class: "
              + (markedSource == null
              ? "it carries no @GeneratedByProxyBuilder marker of jCustos-processor"
              : "its marker names " + markedSource)
              + ". A hand-written or left-over class of that name has no guards.",
          "Remove the class of that name, keep generated sources out of the compiler "
              + "inputs and rebuild with clean; the build fails with "
              + "processing/wrapper-not-written while the name is taken."));
    }
    Set<String> missing = new TreeSet<>(methods);
    try {
      for (Method declared : generatedType.getDeclaredMethods()) {
        missing.remove(declared.getName());
      }
    } catch (LinkageError unresolvable) {
      warnings.add(new ProcessorWarning(
          "processor/wrapper-not-loadable",
          "Methods of the indexed wrapper " + generatedType.getName()
              + " cannot be resolved: " + unresolvable,
          fixSnippet()));
      return generatedForSource;
    }
    if (!missing.isEmpty()) {
      warnings.add(new ProcessorWarning(
          "processor/wrapper-missing-guarded-methods",
          "The index lists guarded methods that the wrapper " + generatedType.getName()
              + " does not declare: " + String.join(", ", missing) + " (source: "
              + sourceType.getName() + "). They are inherited from the source class unguarded.",
          "Rebuild with clean so that the wrapper is generated from the current source class."));
    }
    return generatedForSource;
  }

  /**
   * The {@code sourceClass} of the {@code @GeneratedByProxyBuilder} marker of
   * {@code jCustos-processor} on {@code type}, or {@code null} when there is none.
   */
  private static String markedSourceClass(Class<?> type) {
    for (Annotation annotation : type.getDeclaredAnnotations()) {
      Class<? extends Annotation> annotationType = annotation.annotationType();
      if (!WrapperIndexFormat.GENERATED_MARKER.equals(annotationType.getName())) {
        continue;
      }
      try {
        Object processor = annotationType.getMethod("processor").invoke(annotation);
        Object sourceClass = annotationType.getMethod("sourceClass").invoke(annotation);
        return WrapperIndexFormat.SECURED_PROCESSOR.equals(processor)
            ? (String) sourceClass
            : null;
      } catch (ReflectiveOperationException | ClassCastException unreadable) {
        return null;
      }
    }
    return null;
  }

  private static GeneratedJCustosWrapper.Kind parseKind(String[] parts,
                                                          String sourceUrl,
                                                          String line,
                                                          List<ProcessorWarning> warnings) {
    if (parts.length < 6 || parts[5] == null || parts[5].isBlank()) {
      return GeneratedJCustosWrapper.Kind.SECURED;
    }
    String raw = parts[5].trim();
    if (WrapperIndexFormat.KIND_PROPAGATING.equals(raw)) {
      return GeneratedJCustosWrapper.Kind.PROPAGATING;
    }
    if (WrapperIndexFormat.KIND_SECURED.equals(raw)) {
      return GeneratedJCustosWrapper.Kind.SECURED;
    }
    warnings.add(new ProcessorWarning(
        "processor/index-malformed",
        "Unknown wrapper kind '" + raw + "' in " + sourceUrl + ": " + line,
        "Use 'secured' or 'propagating' as the sixth field; defaulting to SECURED."));
    return GeneratedJCustosWrapper.Kind.SECURED;
  }

  private static Class<?> loadOrNull(ClassLoader cl, String fqn, List<ProcessorWarning> warnings) {
    try {
      return Class.forName(fqn, false, cl);
    } catch (ClassNotFoundException | LinkageError e) {
      return null;
    }
  }

  private static String fixSnippet() {
    return "Add jCustos-processor to <annotationProcessorPaths>:\n"
        + "  <path>\n"
        + "    <groupId>eu.jsentinel.jcustos</groupId>\n"
        + "    <artifactId>jCustos-processor</artifactId>\n"
        + "    <version>${jcustos.version}</version>\n"
        + "  </path>";
  }

  /** Test-only helper exposing the resource path. */
  static Map<String, Object> internalsForTesting() {
    return Map.of("path", RESOURCE_PATH);
  }
}
