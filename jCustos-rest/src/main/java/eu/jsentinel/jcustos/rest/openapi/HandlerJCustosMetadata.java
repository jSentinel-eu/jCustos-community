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
package eu.jsentinel.jcustos.rest.openapi;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.lang.reflect.Method;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

import static java.util.Objects.requireNonNull;

/**
 * Result of running
 * {@link OpenApiJCustosMetadataGenerator#generate} on a handler
 * class.
 *
 * <p><strong>Use {@link #operations()} for the OpenAPI {@code security}
 * section</strong> (SL205, since 00.87.00): one {@link OperationSecurity} per
 * public handler method, keyed on its signature, with the one rule the runtime
 * applies to it - a restriction on the method replaces the restriction of the
 * class, {@code @PublicRoute} on the method opens it, inherited methods and
 * overridden restricted declarations count, and more than one restriction on one
 * element is refused.
 *
 * <p>{@link #classLevel()} and {@link #methods()} describe the annotations
 * written on the class and on the methods it declares, nothing more. They are not
 * the access rule: the runtime does <em>not</em> combine them with AND, as this
 * class said until 00.86.00 - a method restriction replaces the class restriction,
 * so {@code @RequiresRole("ADMIN")} on the class and
 * {@code @RequiresPermission("report:read")} on {@code report()} admit every
 * subject with {@code report:read}, also without the role. {@link #methods()} is
 * keyed on the method name, so overloads share one entry.
 *
 * @param handlerClassName  fully qualified handler class name; non-blank
 * @param classLevel        the restriction annotations written on the class;
 *                          non-null, immutable
 * @param methods           the restriction annotations written on the methods the
 *                          class declares, keyed on method name; non-null,
 *                          immutable, contains no {@code null} keys or values
 * @param operations        the access rule in force per operation, keyed on
 *                          {@link OperationSecurity#signatureOf(Method)}; non-null,
 *                          immutable, ordered by signature (since 00.87.00)
 */
@ExperimentalJCustosApi
public record HandlerJCustosMetadata(
    String handlerClassName,
    List<JCustosRequirement> classLevel,
    Map<String, List<JCustosRequirement>> methods,
    Map<String, OperationSecurity> operations
) {

  /** Validates the components and freezes the collections. */
  public HandlerJCustosMetadata {
    if (handlerClassName == null || handlerClassName.isBlank()) {
      throw new IllegalArgumentException("handlerClassName must not be blank");
    }
    requireNonNull(classLevel, "classLevel must not be null");
    requireNonNull(methods, "methods must not be null");
    requireNonNull(operations, "operations must not be null");
    classLevel = List.copyOf(classLevel);
    // Defensive copy of each list inside the map
    var copy = new LinkedHashMap<String, List<JCustosRequirement>>(methods.size());
    for (var entry : methods.entrySet()) {
      String name = entry.getKey();
      if (name == null || name.isBlank()) {
        throw new IllegalArgumentException("methods keys must not be blank");
      }
      List<JCustosRequirement> reqs = entry.getValue();
      requireNonNull(reqs, "methods values must not be null");
      copy.put(name, List.copyOf(reqs));
    }
    methods = Map.copyOf(copy);
    var ordered = new TreeMap<String, OperationSecurity>();
    for (var entry : operations.entrySet()) {
      OperationSecurity operation = requireNonNull(entry.getValue(),
          "operations values must not be null");
      if (!operation.signature().equals(entry.getKey())) {
        throw new IllegalArgumentException("operations must be keyed on their signature");
      }
      ordered.put(entry.getKey(), operation);
    }
    operations = Collections.unmodifiableMap(ordered);
  }

  /**
   * The metadata of 00.86.00, without operations.
   *
   * @param handlerClassName fully qualified handler class name; non-blank
   * @param classLevel       the restriction annotations written on the class; non-null
   * @param methods          the restriction annotations written on the methods; non-null
   */
  public HandlerJCustosMetadata(String handlerClassName,
                                List<JCustosRequirement> classLevel,
                                Map<String, List<JCustosRequirement>> methods) {
    this(handlerClassName, classLevel, methods, Map.of());
  }

  /**
   * The access rule of {@code method} (SL205).
   *
   * @param method a public handler method of the class; non-null
   * @return the rule, or empty when the method is no operation of the class
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public Optional<OperationSecurity> operation(Method method) {
    return Optional.ofNullable(operations.get(OperationSecurity.signatureOf(method)));
  }

  /**
   * @return {@code true} when there is no class-level and no method-level
   *         annotation; says nothing about {@link #operations()} - an
   *         unannotated class may still inherit a restriction
   */
  public boolean isEmpty() {
    return classLevel.isEmpty() && methods.isEmpty();
  }
}
