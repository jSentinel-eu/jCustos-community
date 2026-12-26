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
import java.util.Arrays;
import java.util.stream.Collectors;

import static java.util.Objects.requireNonNull;

/**
 * The access rule that applies to one REST operation, as {@code RestAuthorizationFilter} decides
 * it (SL205, CWE-1068, CWE-684): exactly one entry per handler method, derived from
 * {@code JCustosAnnotationScanner.scan(method, handlerClass)} and the {@code @PublicRoute} check of
 * the filter ({@code RestAuthorizationFilter.isDeclaredPublic}).
 *
 * <p>The rule the runtime applies, and therefore this record:</p>
 * <ol>
 *   <li>a restriction on the method (or on the override the handler class runs) applies alone -
 *       it <em>replaces</em> the restriction of the class, it is not added to it;</li>
 *   <li>otherwise {@code @PublicRoute} on the method, its declaring class or the handler class
 *       opens the operation;</li>
 *   <li>otherwise the restriction of the handler class applies - also to a method the class only
 *       inherits;</li>
 *   <li>otherwise the restriction of a declaration the method overrides or implements;</li>
 *   <li>more than one restriction on one element is refused: the filter fails the request instead
 *       of choosing one.</li>
 * </ol>
 *
 * @param signature   the key of the operation: method name and parameter types, for example
 *                    {@code find(java.lang.String)}; non-blank
 * @param methodName  the method name; non-blank
 * @param access      how the operation is protected; non-null
 * @param requirement the requirement of a {@link Access#RESTRICTED} operation; {@code null} for
 *                    every other access
 * @param restriction the fully qualified type of the restriction annotation in force for
 *                    {@link Access#RESTRICTED} and {@link Access#RESTRICTED_NOT_EXPORTABLE};
 *                    {@code null} otherwise
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public record OperationSecurity(
    String signature,
    String methodName,
    Access access,
    JCustosRequirement requirement,
    String restriction
) {

  /** Validates the components against the access. */
  public OperationSecurity {
    if (signature == null || signature.isBlank()) {
      throw new IllegalArgumentException("signature must not be blank");
    }
    if (methodName == null || methodName.isBlank()) {
      throw new IllegalArgumentException("methodName must not be blank");
    }
    requireNonNull(access, "access must not be null");
    if ((access == Access.RESTRICTED) != (requirement != null)) {
      throw new IllegalArgumentException("a requirement belongs to a RESTRICTED operation only");
    }
    boolean restricted = access == Access.RESTRICTED || access == Access.RESTRICTED_NOT_EXPORTABLE;
    if (restricted != (restriction != null && !restriction.isBlank())) {
      throw new IllegalArgumentException(
          "a restriction type belongs to a RESTRICTED or RESTRICTED_NOT_EXPORTABLE operation only");
    }
  }

  /**
   * The key of {@code method} in {@link HandlerJCustosMetadata#operations()}: its name and the
   * type names of its parameters, so that overloads have keys of their own.
   *
   * @param method the handler method; non-null
   * @return for example {@code find(java.lang.String,int)}
   */
  public static String signatureOf(Method method) {
    requireNonNull(method, "method must not be null");
    return method.getName() + Arrays.stream(method.getParameterTypes())
        .map(Class::getTypeName)
        .collect(Collectors.joining(",", "(", ")"));
  }

  /** How an operation is protected at run time. */
  public enum Access {
    /**
     * A restriction the generator can describe applies: {@link #requirement()} names it. A
     * request of a subject that does not satisfy it is refused - without a subject as
     * unauthenticated ({@code 401}), otherwise as forbidden ({@code 403}).
     */
    RESTRICTED,
    /**
     * A restriction applies that the generator cannot translate - {@code @ProtectedBy} or a
     * restriction annotation of the application's own. The operation is protected; what it
     * requires is decided by the restriction's evaluator. {@link #restriction()} names its type.
     */
    RESTRICTED_NOT_EXPORTABLE,
    /** {@code @PublicRoute} opens the operation: it is served without a subject. */
    PUBLIC,
    /**
     * Neither a restriction nor {@code @PublicRoute}: served to everybody with allow-by-omission,
     * refused with deny-by-default (JS-SEC-024).
     */
    UNRESTRICTED,
    /**
     * The scanner refuses the restriction - more than one restriction on one element, a repeated
     * restriction, or a restriction bound to a class that is no evaluator. The filter does not
     * serve the operation; it fails the request.
     */
    INVALID
  }
}
