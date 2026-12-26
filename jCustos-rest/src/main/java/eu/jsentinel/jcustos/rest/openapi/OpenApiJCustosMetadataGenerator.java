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

import eu.jsentinel.jcustos.authorization.annotations.RequiresAllPermissions;
import eu.jsentinel.jcustos.authorization.annotations.RequiresAnyPermission;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPolicy;
import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.impl.AnnotationAccessEvaluatorPair;
import eu.jsentinel.jcustos.authorization.impl.JCustosAnnotationScanner;
import eu.jsentinel.jcustos.rest.RestAuthorizationFilter;

import java.lang.annotation.Annotation;
import java.lang.reflect.AnnotatedElement;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static java.util.Objects.requireNonNull;

/**
 * Extracts security-annotation metadata from a REST handler class
 * so applications can render an OpenAPI {@code security} section
 * without re-implementing annotation introspection.
 * <p>
 * Reads the five framework-supplied annotations from
 * {@code authorization.annotations}:
 * <ul>
 *   <li>{@link RequiresPermission} → {@link JCustosRequirement.Scheme#PERMISSION}
 *       with {@link JCustosRequirement.Operator#ALL}.</li>
 *   <li>{@link RequiresAllPermissions} → same as above (alias).</li>
 *   <li>{@link RequiresAnyPermission} → {@code PERMISSION} +
 *       {@link JCustosRequirement.Operator#ANY}.</li>
 *   <li>{@link RequiresRole} → {@link JCustosRequirement.Scheme#ROLE}
 *       with {@code ALL}.</li>
 *   <li>{@link RequiresPolicy} → {@link JCustosRequirement.Scheme#POLICY}
 *       with {@code ALL}.</li>
 * </ul>
 *
 * <p><strong>The access rule per operation (SL205, since 00.87.00).</strong>
 * {@link HandlerJCustosMetadata#operations()} holds one {@link OperationSecurity}
 * for every public instance method of the handler class - {@code getMethods()},
 * inherited methods included, as the DX handler discovery sees them - derived from
 * the decision the runtime takes: {@link JCustosAnnotationScanner#scan(Method, Class)}
 * and {@link RestAuthorizationFilter#isDeclaredPublic(Method, Class)}, the two
 * lookups of {@code RestAuthorizationFilter}. A restriction on a method therefore
 * replaces the class restriction, {@code @PublicRoute} opens a method of a
 * restricted class, an inherited method carries the restriction of the handler
 * class, an overriding method that of the declaration it overrides, overloads have
 * keys of their own, and an element with more than one restriction is reported as
 * {@link OperationSecurity.Access#INVALID} instead of as a list. Until 00.86.00 the
 * generator read the declared methods only and described class and method
 * annotations as combined with AND, which the runtime never did.
 *
 * <p>Custom application annotations (annotated with
 * {@code @JCustosAnnotation}) and {@code @ProtectedBy} cannot be translated -
 * their semantics are app-specific. Since 00.87.00 such an operation is reported as
 * {@link OperationSecurity.Access#RESTRICTED_NOT_EXPORTABLE} with the annotation
 * type, never as open. {@link HandlerJCustosMetadata#classLevel()} and
 * {@link HandlerJCustosMetadata#methods()} still list the five framework
 * annotations as they are written, for information only.
 *
 * <p>The generator is thread-safe; it caches scan results like the filter.
 */
@ExperimentalJCustosApi
public final class OpenApiJCustosMetadataGenerator {

  /** The lookups of the runtime; results are cached per method and class. */
  private final JCustosAnnotationScanner scanner = new JCustosAnnotationScanner();

  /** Default constructor. */
  public OpenApiJCustosMetadataGenerator() {
  }

  /**
   * Runs the extraction.
   *
   * @param handlerClass REST handler class; non-null
   * @return metadata block; never {@code null} (may be
   *         {@link HandlerJCustosMetadata#isEmpty() empty} for
   *         classes that carry no framework security annotations)
   */
  public HandlerJCustosMetadata generate(Class<?> handlerClass) {
    requireNonNull(handlerClass, "handlerClass must not be null");
    List<JCustosRequirement> classLevel = extract(handlerClass);
    Map<String, List<JCustosRequirement>> methods = new LinkedHashMap<>();
    for (Method method : handlerClass.getDeclaredMethods()) {
      if (method.isSynthetic() || method.isBridge()) {
        continue;
      }
      if (Modifier.isStatic(method.getModifiers())) {
        continue;
      }
      List<JCustosRequirement> reqs = extract(method);
      if (!reqs.isEmpty()) {
        methods.put(method.getName(), reqs);
      }
    }
    Map<String, OperationSecurity> operations = new LinkedHashMap<>();
    for (Method method : handlerClass.getMethods()) {
      // the methods the DX discovery treats as handler operations (JS-SEC-114)
      if (method.isSynthetic() || method.isBridge() || Modifier.isStatic(method.getModifiers())
          || method.getDeclaringClass() == Object.class) {
        continue;
      }
      OperationSecurity operation = operation(method, handlerClass);
      operations.put(operation.signature(), operation);
    }
    return new HandlerJCustosMetadata(handlerClass.getName(), classLevel, methods, operations);
  }

  /** SL205: the decision of RestAuthorizationFilter for {@code method} on {@code handlerClass}. */
  private OperationSecurity operation(Method method, Class<?> handlerClass) {
    String signature = OperationSecurity.signatureOf(method);
    Optional<AnnotationAccessEvaluatorPair<Annotation>> restriction;
    try {
      restriction = scanner.scan(method, handlerClass);
    } catch (IllegalStateException | IllegalArgumentException refused) {
      // the filter fails such a request; it is neither open nor described by one requirement
      return new OperationSecurity(signature, method.getName(),
          OperationSecurity.Access.INVALID, null, null);
    }
    if (restriction.isPresent()) {
      Annotation annotation = restriction.get().annotation();
      String type = annotation.annotationType().getName();
      List<JCustosRequirement> requirement = requirementOf(annotation);
      return requirement.isEmpty()
          ? new OperationSecurity(signature, method.getName(),
              OperationSecurity.Access.RESTRICTED_NOT_EXPORTABLE, null, type)
          : new OperationSecurity(signature, method.getName(),
              OperationSecurity.Access.RESTRICTED, requirement.getFirst(), type);
    }
    return new OperationSecurity(signature, method.getName(),
        RestAuthorizationFilter.isDeclaredPublic(method, handlerClass)
            ? OperationSecurity.Access.PUBLIC
            : OperationSecurity.Access.UNRESTRICTED,
        null, null);
  }

  /** The requirement of one restriction annotation, or empty for a type that is not one of the five. */
  private static List<JCustosRequirement> requirementOf(Annotation annotation) {
    return switch (annotation) {
      case RequiresPermission rp -> List.of(new JCustosRequirement(
          JCustosRequirement.Scheme.PERMISSION, JCustosRequirement.Operator.ALL,
          Arrays.asList(rp.value())));
      case RequiresAllPermissions rap -> List.of(new JCustosRequirement(
          JCustosRequirement.Scheme.PERMISSION, JCustosRequirement.Operator.ALL,
          Arrays.asList(rap.value())));
      case RequiresAnyPermission rany -> List.of(new JCustosRequirement(
          JCustosRequirement.Scheme.PERMISSION, JCustosRequirement.Operator.ANY,
          Arrays.asList(rany.value())));
      case RequiresRole rr -> List.of(new JCustosRequirement(
          JCustosRequirement.Scheme.ROLE, JCustosRequirement.Operator.ALL,
          Arrays.asList(rr.value())));
      case RequiresPolicy rpol -> List.of(new JCustosRequirement(
          JCustosRequirement.Scheme.POLICY, JCustosRequirement.Operator.ALL,
          Arrays.asList(rpol.value())));
      default -> List.of();
    };
  }

  /** The five framework annotations as written on {@code element}, for information only. */
  private List<JCustosRequirement> extract(AnnotatedElement element) {
    List<JCustosRequirement> out = new ArrayList<>(4);
    RequiresPermission rp = element.getAnnotation(RequiresPermission.class);
    if (rp != null) {
      out.add(new JCustosRequirement(
          JCustosRequirement.Scheme.PERMISSION,
          JCustosRequirement.Operator.ALL,
          Arrays.asList(rp.value())));
    }
    RequiresAllPermissions rap = element.getAnnotation(RequiresAllPermissions.class);
    if (rap != null) {
      out.add(new JCustosRequirement(
          JCustosRequirement.Scheme.PERMISSION,
          JCustosRequirement.Operator.ALL,
          Arrays.asList(rap.value())));
    }
    RequiresAnyPermission rany = element.getAnnotation(RequiresAnyPermission.class);
    if (rany != null) {
      out.add(new JCustosRequirement(
          JCustosRequirement.Scheme.PERMISSION,
          JCustosRequirement.Operator.ANY,
          Arrays.asList(rany.value())));
    }
    RequiresRole rr = element.getAnnotation(RequiresRole.class);
    if (rr != null) {
      out.add(new JCustosRequirement(
          JCustosRequirement.Scheme.ROLE,
          JCustosRequirement.Operator.ALL,
          Arrays.asList(rr.value())));
    }
    RequiresPolicy rpol = element.getAnnotation(RequiresPolicy.class);
    if (rpol != null) {
      out.add(new JCustosRequirement(
          JCustosRequirement.Scheme.POLICY,
          JCustosRequirement.Operator.ALL,
          Arrays.asList(rpol.value())));
    }
    return List.copyOf(out);
  }
}
