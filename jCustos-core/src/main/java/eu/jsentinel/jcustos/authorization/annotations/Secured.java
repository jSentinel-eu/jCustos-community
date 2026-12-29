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
package eu.jsentinel.jcustos.authorization.annotations;

import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

import static java.lang.annotation.ElementType.TYPE;

/**
 * Compile-time trigger for the {@code security-processor} annotation
 * processor. Marks a concrete class (not an interface) for which an
 * auto-generated {@code <Type>Secured} wrapper subclass shall be emitted
 * during compilation. The generated wrapper overrides every public,
 * non-final, non-static method of the original and inserts a
 * {@link eu.jsentinel.jcustos.authorization.api.JCustosEnforcer}
 * call ahead of the {@code super.<method>(...)} delegate of
 * <em>every</em> overridden method (JS-SEC-156). A restriction written on
 * the method or on the class itself with one of these annotations is
 * lowered into the explicit enforcer API:
 *
 * <ul>
 *   <li>{@link RequiresRole}</li>
 *   <li>{@link RequiresPermission}</li>
 *   <li>{@link RequiresAnyPermission}</li>
 *   <li>{@link RequiresAllPermissions}</li>
 * </ul>
 *
 * <p>Everything else goes through
 * {@code JCustosEnforcer.enforce(Method, Class)}, the call behind
 * {@code SecuredProxy}, so that both paths decide alike:
 * {@link RequiresPolicy @RequiresPolicy} (since 00.84.30, SB11: the policy
 * sees the method name as operation and the decision is audited as a
 * {@code PolicyEvaluated} event), {@link ProtectedBy @ProtectedBy},
 * consumer-defined and composed restriction annotations (JS-SEC-154), a
 * restriction inherited from a supertype, a restriction on a supertype declaration the class overrides
 * without repeating it (JS-SEC-159), and a method without any restriction,
 * which deny-by-default then denies unless it carries
 * {@link PublicRoute @PublicRoute}. One difference remains by design: the
 * resource name of the access context is the {@code @Secured} class in the
 * wrapper and the interface passed to {@code SecuredProxy.wrap(..)} on the
 * proxy path, so a policy that checks the resource name has to accept both.
 *
 * <p><strong>With {@code @PropagateToken} (SC069, since 00.87.00).</strong> The
 * generated {@code <Type>Secured} does not propagate a token, and the
 * propagation processor refuses to generate its unguarded
 * {@code <Type>Propagating} wrapper for a {@code @Secured} class (compile error
 * {@code propagation/secured-target}). Put {@code @PropagateToken} on an interface
 * and wrap the guarded instance with {@code PropagatingProxy.wrap(Iface.class,
 * new XSecured())}; that proxy runs the token strategy before the guard.
 *
 * <p>This annotation itself does <strong>not</strong> trigger
 * runtime enforcement and carries no {@link JCustosAnnotation}
 * meta-binding. It is consumed at compile time only — retention is
 * {@link RetentionPolicy#SOURCE} so the marker does not appear in
 * the class file.
 *
 * <p>For runtime-only enforcement via {@code java.lang.reflect.Proxy}
 * (interfaces) use
 * {@code eu.jsentinel.jcustos.standalone.SecuredProxy.wrap(...)}
 * instead — that path requires neither this annotation nor the
 * annotation processor.
 *
 * <p>Constraints checked by the annotation processor:
 * <ul>
 *   <li>The annotated type must not be {@code final} (the wrapper
 *       extends it).</li>
 *   <li>Methods to be guarded must be {@code public}, non-final and
 *       non-static. A restriction annotation on a method the wrapper does
 *       not override - {@code final}, {@code private}, {@code static},
 *       {@code protected}, package-private, or excluded from the wrapper -
 *       raises the compile error
 *       {@code processing/unenforceable-security-annotation}.</li>
 *   <li>{@link Object} methods ({@code equals}, {@code hashCode},
 *       {@code toString}, {@code finalize}) are not wrapped.</li>
 *   <li>SC021 (since 00.87.00): the wrapper is generated from the members the
 *       class has when the processor sees it, and it cannot be generated again.
 *       A public, overridable method that another annotation processor adds
 *       later - Lombok's {@code @Getter}, {@code @Setter} or {@code @Data} when
 *       Lombok runs after {@code jCustos-processor}, and
 *       {@code @lombok.experimental.Delegate} in every order - raises the compile
 *       error {@code processing/method-added-after-wrapper}; a method that was
 *       present but left out by the generator raises
 *       {@code processing/method-not-wrapped}. Put {@code lombok} before
 *       {@code jCustos-processor} in {@code <annotationProcessorPaths>}, and
 *       write delegating methods out instead of using {@code @Delegate}.</li>
 *   <li>SL118 (since 00.87.00, CWE-862): the wrapper guards only callers that
 *       instantiate {@code <Type>Secured}. A public constructor of the
 *       annotated class - declared, or the implicit default constructor -
 *       lets any caller create the unguarded class directly and raises the
 *       warning {@code processing/source-class-instantiable}; with the
 *       processor option {@code -Ajcustos.secured.strictConstruction=true}
 *       it is a compile error. Declare the constructors {@code protected}:
 *       the generated wrapper keeps public constructors regardless. A
 *       {@code protected} constructor keeps only code in other packages
 *       from calling it: code in the same package and an anonymous subclass
 *       ({@code new Type() {}}) can still create the unguarded class, and no
 *       diagnostic reports either path (RF11). Keep an annotated class in a
 *       package without other callers, or refuse other instances in its
 *       constructor ({@code if (!(this instanceof TypeSecured)) throw ...}).
 *       {@code jCustos-autoservice-processor} refuses
 *       {@code @JCustosAutoService} on an annotated class
 *       ({@code autoservice/secured-source-registered}), since
 *       {@code ServiceLoader} would instantiate the unguarded class; register
 *       {@code <Type>Secured} by hand instead.</li>
 * </ul>
 */
@Retention(RetentionPolicy.SOURCE)
@Target(TYPE)
public @interface Secured {
}
