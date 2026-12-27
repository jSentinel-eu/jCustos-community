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
package eu.jsentinel.jcustos.authorization.impl;

import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;
import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;
import eu.jsentinel.jcustos.authorization.api.AccessEvaluator;
import eu.jsentinel.jcustos.authorization.api.AuthorizationEvaluator;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.lang.annotation.Annotation;
import java.lang.annotation.Repeatable;
import java.lang.reflect.AnnotatedElement;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.StringJoiner;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Scans annotated elements for {@link JCustosAnnotation}-meta-annotated
 * restriction annotations and resolves the corresponding evaluator class.
 * <p>
 * A restriction is an annotation whose type carries {@link JCustosAnnotation} naming an
 * evaluator - an {@link AccessEvaluator} or an {@link AuthorizationEvaluator}. An
 * annotation whose binding is declared {@link JCustosAnnotation.Kind#ADVICE}, such as
 * {@code @PropagateToken}, is not a restriction and is ignored: it used to be taken for
 * one, so a class-level {@code @PropagateToken} made every method of the class scan as
 * restricted, and the enforcer then failed on an evaluator it could not run - while the
 * {@code @Secured} wrapper left those methods unguarded even under deny-by-default
 * (since 00.84.00).
 * <p>
 * <strong>Misbound restrictions (SL021, CWE-1188, CWE-862).</strong> From 00.84.00 to
 * 00.86.x every binding to a class that is not an evaluator was ignored the same way, so a
 * restriction annotation bound to the wrong class protected nothing and kept deny-by-default
 * from applying. Since 00.87.00 only a binding declared {@code ADVICE} is ignored; a
 * restriction binding without an evaluator - written on the element or carried by a composed
 * annotation - raises {@link IllegalStateException} naming the annotation and the bound class.
 * <p>
 * A restriction is found in three places: written on the element itself, inherited
 * from the superclass or an implemented interface (JS-SEC-040, JS-SEC-081), or
 * declared on an annotation type the element carries - a <em>composed</em>
 * annotation such as {@code @Retention(RUNTIME) @RequiresRole("ADMIN") @interface AdminOnly}
 * (JS-SEC-154). Composition is resolved exactly one level deep. A restriction
 * composed more deeply - {@code @AdminOnly @interface SuperAdmin} - is not resolved,
 * and it is not ignored either: it raises {@link IllegalStateException}, because
 * treating the element as unrestricted would open what its author meant to close
 * (since 00.84.00). An element may carry one restriction only, however it is
 * written; a second one raises {@link IllegalStateException}.
 * <p>
 * <strong>Retention (SB43, CWE-862).</strong> The scanner reads annotations through
 * reflection, so it sees only those declared {@code @Retention(RetentionPolicy.RUNTIME)}
 * - the annotation written on the element as well as the restriction a composed
 * annotation carries. A restriction annotation without it (Java's default is
 * {@code CLASS}) does not exist at run time, and the element scans as unrestricted.
 * The {@code @Secured} processor refuses such an annotation at compile time with
 * {@code processing/restriction-not-runtime-retained} (since 00.84.30); the run-time
 * paths cannot detect it.
 * <p>
 * <strong>Repeated restrictions (SB14, CWE-862).</strong> A restriction annotation type
 * declared {@link Repeatable @Repeatable} and written twice on one element is stored by
 * the compiler as a single <em>container</em> annotation, and the container type carries
 * no {@link JCustosAnnotation}. The scanner used to see neither restriction, so adding a
 * second {@code @RequiresScope} to tighten a method removed its protection altogether.
 * A container of a restriction - or of an annotation that composes one - now raises
 * {@link IllegalStateException}, whether the compiler wrote it for a repeated annotation
 * or the author wrote it by hand with a single element, on the element itself and on a
 * composed annotation type alike. Restriction annotations should not be
 * {@code @Repeatable}; several values belong in one array attribute (since 00.84.30).
 * <p>
 * <strong>Several supertypes (SB12, CWE-863).</strong> A class or interface without a
 * restriction of its own considers its superclass and every interface it names directly,
 * each resolved by the same rules. A restriction written on the type itself still wins
 * and ends the search (the most derived restriction wins). Of the inherited ones, a
 * restriction declared on a supertype of another candidate's declaring type is
 * overridden by that candidate and drops out; the same interface reached along several
 * paths counts once. If the restrictions that remain are not all equal
 * ({@link Annotation#equals}), the type is ambiguous and the scan raises
 * {@link IllegalStateException}, naming the restrictions and the types that declare them.
 * Until 00.84.30 the superclass, then the interfaces in declaration order were walked and
 * the first restriction found won, so {@code interface DocumentService extends
 * DocumentReader, DocumentAdmin} took {@code @RequiresRole("USER")} from
 * {@code DocumentReader} for every method, including {@code DocumentAdmin#purge}, and
 * reordering the {@code extends} list changed the authorisation. A type that inherits
 * two different restrictions has to declare its own.
 * <p>
 * <strong>Methods (JS-SEC-070, JS-SEC-114).</strong> The restriction of a method is
 * looked up in this order, and the first hit wins:
 * <ol>
 *   <li>the restriction written on the method that runs;</li>
 *   <li>{@link PublicRoute} on that method - the explicit opt-out, the result is
 *       empty;</li>
 *   <li>the restriction of the class the method is invoked on, as
 *       {@link #scan(Class)} resolves it;</li>
 *   <li>the restriction written on a declaration the method overrides or
 *       implements, in a superclass or an interface, the nearest one first.
 *       Declarations on sibling branches - the superclass and an interface, or two
 *       interfaces - that carry different restrictions are ambiguous and raise
 *       {@link IllegalStateException} (SB12).</li>
 * </ol>
 * "The class the method is invoked on" is the declaring class for
 * {@link #scan(Method)}. That is wrong for a method a handler class merely
 * <em>inherits</em>: {@code AdminHandlers.class.getMethod("deleteAll")} yields a
 * {@code Method} of the base class, and the {@code Method} does not remember
 * {@code AdminHandlers}. Callers that know the class pass it to
 * {@link #scan(Method, Class)}.
 * <p>
 * Results are cached per element. This class is Vaadin-free and can be
 * unit-tested independently.
 */
public final class JCustosAnnotationScanner {

  /** Creates a new scanner with an empty cache. */
  public JCustosAnnotationScanner() {
  }

  private final Map<AnnotatedElement, Optional<AnnotationAccessEvaluatorPair<Annotation>>> cache =
      new ConcurrentHashMap<>();

  /** Results of {@link #scan(Method, Class)}; the pair of both is the key (JS-SEC-114). */
  private final Map<MethodOnClass, Optional<AnnotationAccessEvaluatorPair<Annotation>>> methodCache =
      new ConcurrentHashMap<>();

  /** Cache key of {@link #scan(Method, Class)}. */
  private record MethodOnClass(Method method, Class<?> handlerClass) {
  }

  /**
   * Scans the given class for a restriction annotation and returns the
   * annotation together with the evaluator class declared via
   * {@link JCustosAnnotation}.
   *
   * @param navigationTarget the class to scan
   * @return the pair, or empty if no restriction annotation is present
   * @throws IllegalStateException if more than one restriction annotation is found, or
   *                               a repeatable restriction is repeated (SB14)
   */
  public Optional<AnnotationAccessEvaluatorPair<Annotation>> scan(Class<?> navigationTarget) {
    return scan((AnnotatedElement) navigationTarget);
  }

  /**
   * Scans the given method for a restriction annotation and returns the
   * annotation together with the evaluator class declared via
   * {@link JCustosAnnotation}. The method is taken to be invoked on its declaring
   * class; see the class description for the lookup order and
   * {@link #scan(Method, Class)} for methods a class inherits.
   *
   * @param method the method to scan
   * @return the pair, or empty if no restriction annotation is present
   * @throws IllegalStateException if more than one restriction annotation is found, or
   *                               a repeatable restriction is repeated (SB14)
   */
  public Optional<AnnotationAccessEvaluatorPair<Annotation>> scan(Method method) {
    return scan((AnnotatedElement) method);
  }

  /**
   * Scans a method as it is invoked on {@code handlerClass} (JS-SEC-114, CWE-862).
   * <p>
   * A {@code Method} obtained through {@code handlerClass.getMethod(...)} belongs to the
   * class that declares it. For an inherited method that is a base class, and
   * {@link #scan(Method)} then never sees the restriction of the class the request is
   * actually served by: {@code @RequiresRole("ADMIN") class AdminHandlers extends
   * CrudHandlers} left {@code CrudHandlers#deleteAll} open to everybody. This overload
   * resolves the method that runs on {@code handlerClass} - the override, if the class
   * or one of its superclasses has one - and falls back to the restriction of
   * {@code handlerClass} itself. The lookup order is the one in the class description.
   *
   * @param method       the handler method, declared by {@code handlerClass} or by one of
   *                     its supertypes; non-null
   * @param handlerClass the class whose instance serves the call; non-null
   * @return the pair, or empty if no restriction applies
   * @throws IllegalArgumentException if {@code handlerClass} is not a subtype of the
   *                                  class that declares {@code method}
   * @throws IllegalStateException    if more than one restriction annotation is found on
   *                                  one element, or a repeatable restriction is repeated
   *                                  on one (SB14)
   * @since 00.84.00
   */
  public Optional<AnnotationAccessEvaluatorPair<Annotation>> scan(Method method, Class<?> handlerClass) {
    Objects.requireNonNull(method, "method must not be null");
    Objects.requireNonNull(handlerClass, "handlerClass must not be null");
    if (!method.getDeclaringClass().isAssignableFrom(handlerClass)) {
      // A wiring error, and one that must not be answered with "no restriction".
      throw new IllegalArgumentException(handlerClass.getName() + " does not inherit "
          + method.getDeclaringClass().getName() + "#" + method.getName());
    }
    return methodCache.computeIfAbsent(
        new MethodOnClass(method, handlerClass),
        key -> doScanMethod(effectiveMethod(key.method(), key.handlerClass()), key.handlerClass()));
  }

  /**
   * The declaration that applies when {@code method} is invoked on an instance of
   * {@code handlerClass}: the most derived declaration with the same signature in the
   * superclass chain of {@code handlerClass}; for a method no class in that chain
   * declares (an interface method, a default method), the most derived redeclaration in
   * the interfaces of {@code handlerClass}; otherwise {@code method} itself.
   *
   * @param method       the method as the caller obtained it; non-null
   * @param handlerClass the class whose instance serves the call; non-null
   * @return the declaration that applies, never {@code null}
   * @since 00.84.00
   */
  public static Method effectiveMethod(Method method, Class<?> handlerClass) {
    Objects.requireNonNull(method, "method must not be null");
    Objects.requireNonNull(handlerClass, "handlerClass must not be null");
    if (!isOverridable(method)) {
      return method;
    }
    for (Class<?> type = handlerClass; type != null && type != Object.class; type = type.getSuperclass()) {
      if (type == method.getDeclaringClass()) {
        return method;
      }
      if (type.isInterface()) {
        break;
      }
      Method redeclared = declaredWithSignature(type, method.getName(), method.getParameterTypes());
      if (redeclared != null && isOverridable(redeclared)) {
        return redeclared;
      }
    }
    Method mostDerived = method;
    for (Class<?> implemented : interfacesOf(handlerClass)) {
      Class<?> current = mostDerived.getDeclaringClass();
      if (implemented == current || !current.isAssignableFrom(implemented)) {
        continue;
      }
      Method redeclared = declaredWithSignature(implemented, method.getName(), method.getParameterTypes());
      if (redeclared != null && isOverridable(redeclared)) {
        mostDerived = redeclared;
      }
    }
    return mostDerived;
  }

  /** Every interface {@code type} is or implements, directly or through a supertype. */
  private static Set<Class<?>> interfacesOf(Class<?> type) {
    Set<Class<?>> interfaces = new LinkedHashSet<>();
    collectInterfaces(type, interfaces);
    return interfaces;
  }

  private static void collectInterfaces(Class<?> type, Set<Class<?>> interfaces) {
    if (type == null) {
      return;
    }
    if (type.isInterface() && !interfaces.add(type)) {
      return;
    }
    collectInterfaces(type.getSuperclass(), interfaces);
    for (Class<?> implemented : type.getInterfaces()) {
      collectInterfaces(implemented, interfaces);
    }
  }

  /**
   * Scans the given annotated element for a restriction annotation and returns
   * the annotation together with the evaluator class declared via
   * {@link JCustosAnnotation}.
   *
   * @param element the annotated element to scan
   * @return the pair, or empty if no restriction annotation is present
   * @throws IllegalStateException if more than one restriction annotation is found, or
   *                               a repeatable restriction is repeated (SB14)
   */
  public Optional<AnnotationAccessEvaluatorPair<Annotation>> scan(AnnotatedElement element) {
    return cache.computeIfAbsent(element, this::doScan);
  }

  /**
   * The restriction written on {@code element} itself - directly or as a composed annotation -
   * without anything it inherits from a supertype, its class or a declaration it overrides.
   * {@link #scan(AnnotatedElement)} answers which restriction applies; this method answers
   * which one the element declares. {@code SecuredProxy} uses it to find restrictions on a
   * delegate class that the proxy would not enforce (SL175).
   *
   * @param element the annotated element; non-null
   * @return the pair, or empty if the element declares no restriction of its own
   * @throws IllegalStateException if more than one restriction annotation is found, or a
   *                               repeatable restriction is repeated (SB14)
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public Optional<AnnotationAccessEvaluatorPair<Annotation>> scanOwn(AnnotatedElement element) {
    Objects.requireNonNull(element, "element must not be null");
    return scanDeclared(element);
  }

  private Optional<AnnotationAccessEvaluatorPair<Annotation>> doScan(AnnotatedElement element) {
    if (element instanceof Class<?> clazz) {
      return classRestriction(clazz, new HashMap<>()).map(Inherited::pair);
    }
    Optional<AnnotationAccessEvaluatorPair<Annotation>> declared = scanDeclared(element);
    if (declared.isPresent()) {
      return declared;
    }
    // JS-SEC-070 (CWE-862): a method without a restriction of its own takes the restriction
    // declared on (or inherited by) its class. The REST filter, the start-up discovery check and
    // the OpenAPI metadata all treat a class-level restriction as applying to every method, so
    // the scanner has to agree — otherwise a handler wired by Method ran unguarded under
    // allow-by-omission while the start-up check reported it as protected. An explicit
    // @PublicRoute on the method is the opt-out and wins over the class default.
    if (element instanceof Method method) {
      return afterOwnRestriction(method, method.getDeclaringClass());
    }
    return Optional.empty();
  }

  /**
   * The restriction of {@code clazz} together with the type that declares it: its own, or
   * the one it inherits unambiguously from its supertypes.
   *
   * @param memo results of this walk per type; a type reached along several paths of a
   *             diamond is resolved once
   */
  private Optional<Inherited> classRestriction(Class<?> clazz, Map<Class<?>, Optional<Inherited>> memo) {
    Optional<Inherited> known = memo.get(clazz);
    if (known != null) {
      return known;
    }
    Optional<Inherited> result;
    Optional<AnnotationAccessEvaluatorPair<Annotation>> declared = scanDeclared(clazz);
    if (declared.isPresent()) {
      result = Optional.of(new Inherited(declared.get(), clazz));
    } else {
      // JS-SEC-040 (CWE-863): a routed subclass of a security-annotated superclass must inherit
      // the restriction (most-derived wins) — otherwise the subclass scans as unprotected and,
      // under allow-by-omission, falls through to unguarded dispatch. `@Inherited` (added to the
      // shipped restriction annotations) does NOT cover consumer-defined restriction
      // annotations, and scanDeclared() reads declared annotations only; walking the supertypes
      // here generalises inheritance to any @JCustosAnnotation-meta-annotated annotation.
      //
      // JS-SEC-081 (CWE-862): SecuredProxy guards interface types, and a sub-interface that
      // redeclares or adds methods used to shed the restriction declared on its super-interface
      // (the superclass of an interface is null, so a superclass walk never saw it).
      //
      // SB12 (CWE-863): every direct supertype is consulted, not the first one that answers.
      // The superclass and the interfaces in declaration order used to be walked and the first
      // restriction found won, so a weaker restriction of one supertype silently replaced a
      // stronger one of another, and reordering an `extends` list changed the authorisation.
      List<Inherited> candidates = new ArrayList<>();
      Class<?> superClass = clazz.getSuperclass();
      if (superClass != null && superClass != Object.class) {
        classRestriction(superClass, memo).ifPresent(candidates::add);
      }
      for (Class<?> implemented : clazz.getInterfaces()) {
        classRestriction(implemented, memo).ifPresent(candidates::add);
      }
      result = unambiguous(candidates, clazz.getName(),
          "Annotate " + clazz.getSimpleName() + " itself.");
    }
    memo.put(clazz, result);
    return result;
  }

  /**
   * SB12 (CWE-863): the one restriction the candidates of several supertypes agree on.
   * <p>
   * A candidate declared on a supertype of another candidate's declaring type is overridden
   * by that candidate - the more derived declaration wins, as along a single chain - and
   * drops out; a declaring type reached along several paths counts once. The remaining
   * candidates must carry equal restrictions ({@link Annotation#equals} compares the type
   * and every attribute value); otherwise nothing tells which one the author meant, and
   * the only safe answer is to refuse.
   *
   * @param candidates the restrictions found on the sibling branches, in walk order
   * @param target     what is being scanned, for the message
   * @param remedy     what the author has to do, for the message
   * @return the agreed restriction, or empty when there is no candidate
   * @throws IllegalStateException if two remaining candidates differ
   */
  private static Optional<Inherited> unambiguous(List<Inherited> candidates, String target,
      String remedy) {
    List<Inherited> remaining = new ArrayList<>();
    for (Inherited candidate : candidates) {
      boolean overridden = false;
      for (Inherited other : candidates) {
        if (other.origin() != candidate.origin()
            && candidate.origin().isAssignableFrom(other.origin())) {
          overridden = true;
          break;
        }
      }
      if (!overridden && remaining.stream().noneMatch(seen -> seen.origin() == candidate.origin())) {
        remaining.add(candidate);
      }
    }
    if (remaining.isEmpty()) {
      return Optional.empty();
    }
    Inherited first = remaining.getFirst();
    for (Inherited other : remaining) {
      if (!other.pair().annotation().equals(first.pair().annotation())) {
        StringJoiner sources = new StringJoiner(" and ");
        for (Inherited each : remaining) {
          sources.add(each.pair().annotation() + " from " + each.origin().getName());
        }
        throw new IllegalStateException("Ambiguous inherited restriction on " + target + ": "
            + sources + ". " + remedy);
      }
    }
    return Optional.of(first);
  }

  /** A restriction and the type whose own declaration carries it (SB12). */
  private record Inherited(AnnotationAccessEvaluatorPair<Annotation> pair, Class<?> origin) {
  }

  /** {@link #scan(Method, Class)} for a method that is already the one that runs. */
  private Optional<AnnotationAccessEvaluatorPair<Annotation>> doScanMethod(Method method, Class<?> handlerClass) {
    Optional<AnnotationAccessEvaluatorPair<Annotation>> declared = scanDeclared(method);
    if (declared.isPresent()) {
      return declared;
    }
    return afterOwnRestriction(method, handlerClass);
  }

  /**
   * Steps two to four of the method lookup, for a method without a restriction of its own.
   * <p>
   * JS-SEC-114 (CWE-862, CWE-863): the last step is new. A method that overrides or
   * implements a restricted declaration without repeating the annotation used to scan as
   * unrestricted whenever its class carried no restriction either - annotations on methods
   * are not inherited in Java - so {@code TenantOps#purge}, overriding
   * {@code @RequiresRole("ADMIN") BaseOps#purge}, was served to everybody. The step comes
   * after the class restriction on purpose: every lookup that found a restriction before
   * 00.84.00 finds the same one now, and only a result that used to be empty can change.
   * {@code @PublicRoute} on an overridden declaration is not inherited; the opt-out has to
   * be written on the method that runs.
   */
  private Optional<AnnotationAccessEvaluatorPair<Annotation>> afterOwnRestriction(
      Method method, Class<?> handlerClass) {
    if (method.isAnnotationPresent(PublicRoute.class)) {
      return Optional.empty();
    }
    Optional<AnnotationAccessEvaluatorPair<Annotation>> fromClass = doScan(handlerClass);
    if (fromClass.isPresent()) {
      return fromClass;
    }
    return scanOverridden(method, handlerClass);
  }

  /**
   * Looks for a restriction on the declarations {@code method} overrides or implements
   * when it runs on {@code handlerClass}. The walk starts at {@code handlerClass}, not at
   * the class that declares the method: a method inherited from a base class may implement
   * an interface only the handler class names. A declaration that carries a restriction
   * ends the walk along its branch, so the nearest declaration wins over the ones it
   * overrides (decision SA14 is unaffected). The branches of one type - its superclass and
   * the interfaces it names - are all followed, and their results must agree as
   * {@link #unambiguous} demands (SB12): two interfaces that declare {@code purge()} with
   * {@code @RequiresRole("USER")} and {@code @RequiresRole("ADMIN")} used to yield whichever
   * came first in the {@code implements} list.
   * <p>
   * A generic declaration is reached through the bridge methods javac generates, and the
   * bridges are collected in every type of the walk (SB15): javac puts a bridge into the
   * class that names the generic type, not into the class that declares the method. In
   * {@code SinkHandlers extends PlainSink implements Sink<String>} the bridge
   * {@code accept(Object)} lies in {@code SinkHandlers} while {@code accept(String)} is
   * inherited from {@code PlainSink}; the restriction on {@code Sink#accept(T)} applies. A
   * bridge is taken up only when its parameter types accept a signature already known, so
   * the extension stays narrow. Its one known over-reach fails closed: a class that inherits
   * {@code accept(String)} and implements {@code Sink<Integer>} with its own
   * {@code accept(Integer)} shares the bridge {@code accept(Object)} between both overloads,
   * and the inherited {@code accept(String)} takes the restriction of {@code Sink#accept(T)}
   * as well.
   */
  private Optional<AnnotationAccessEvaluatorPair<Annotation>> scanOverridden(
      Method method, Class<?> handlerClass) {
    if (!isOverridable(method)) {
      return Optional.empty();
    }
    List<Class<?>[]> signatures = new ArrayList<>();
    signatures.add(method.getParameterTypes());
    addBridgeSignatures(method.getDeclaringClass(), method.getName(), signatures);
    return scanOverriddenIn(handlerClass, method.getName(), signatures, new HashSet<>())
        .map(Inherited::pair);
  }

  private Optional<Inherited> scanOverriddenIn(
      Class<?> type, String name, List<Class<?>[]> signatures, Set<Class<?>> visited) {
    if (type == null || type == Object.class || !visited.add(type)) {
      return Optional.empty();
    }
    for (Class<?>[] signature : signatures) {
      Method declared = declaredWithSignature(type, name, signature);
      if (declared == null || !isOverridable(declared)) {
        continue;
      }
      Optional<AnnotationAccessEvaluatorPair<Annotation>> restriction = scanDeclared(declared);
      if (restriction.isPresent()) {
        return Optional.of(new Inherited(restriction.get(), type));
      }
    }
    // SB15 (CWE-862): the bridges of every type on the walk are collected, not only those of a
    // type that declares the method itself. javac puts the bridge into the class that names
    // the generic type: for `SinkHandlers extends PlainSink implements Sink<String>`,
    // accept(Object) lives in SinkHandlers while accept(String) is declared by PlainSink, so
    // the restriction on Sink#accept(T) used to stay out of reach.
    List<Class<?>[]> known = new ArrayList<>(signatures);
    addBridgeSignatures(type, name, known);
    // SB12 (CWE-863): every branch of this type is followed; the first one that answered
    // used to win, whatever the other branches declared.
    List<Inherited> candidates = new ArrayList<>();
    scanOverriddenIn(type.getSuperclass(), name, known, visited).ifPresent(candidates::add);
    for (Class<?> implemented : type.getInterfaces()) {
      scanOverriddenIn(implemented, name, known, visited).ifPresent(candidates::add);
    }
    return unambiguous(candidates, type.getName() + "#" + name,
        "Annotate the method that runs, or the class it runs on, itself.");
  }

  /**
   * A method that implements a generic declaration has other parameter types than the
   * declaration it overrides ({@code handle(String)} against {@code handle(T)}, erased to
   * {@code handle(Object)}). The compiler records the link as a bridge method in the class
   * that names the generic type - the declaring class itself, or a subclass that inherits
   * the method (SB15); its parameter types are the signature to look for further up.
   */
  private static void addBridgeSignatures(Class<?> type, String name, List<Class<?>[]> signatures) {
    for (Method candidate : type.getDeclaredMethods()) {
      if (!candidate.isBridge() || !candidate.getName().equals(name)) {
        continue;
      }
      Class<?>[] bridged = candidate.getParameterTypes();
      boolean alreadyKnown = false;
      boolean bridgesKnown = false;
      for (Class<?>[] signature : signatures) {
        alreadyKnown |= Arrays.equals(signature, bridged);
        bridgesKnown |= accepts(bridged, signature);
      }
      if (bridgesKnown && !alreadyKnown) {
        signatures.add(bridged);
      }
    }
  }

  /** @return whether every parameter type of {@code wider} accepts the one of {@code narrower} */
  private static boolean accepts(Class<?>[] wider, Class<?>[] narrower) {
    if (wider.length != narrower.length) {
      return false;
    }
    for (int i = 0; i < wider.length; i++) {
      if (!wider[i].isAssignableFrom(narrower[i])) {
        return false;
      }
    }
    return true;
  }

  private static Method declaredWithSignature(Class<?> type, String name, Class<?>[] parameterTypes) {
    Method bridge = null;
    for (Method candidate : type.getDeclaredMethods()) {
      if (candidate.getName().equals(name)
          && Arrays.equals(candidate.getParameterTypes(), parameterTypes)) {
        if (!candidate.isBridge()) {
          return candidate;
        }
        bridge = candidate;
      }
    }
    return bridge;
  }

  /** Static and private methods are neither overridden nor do they override anything. */
  private static boolean isOverridable(Method method) {
    int modifiers = method.getModifiers();
    return !Modifier.isStatic(modifiers) && !Modifier.isPrivate(modifiers);
  }

  private Optional<AnnotationAccessEvaluatorPair<Annotation>> scanDeclared(AnnotatedElement element) {
    // Only the element's OWN restriction annotations — getDeclaredAnnotations() excludes
    // @Inherited annotations surfaced from a superclass, so the explicit supertype walk in
    // classRestriction() stays the single, authoritative inheritance mechanism (most-derived
    // wins) and a subclass that overrides its base's restriction is never counted as "more
    // than one".
    List<Annotation> list = new ArrayList<>();
    for (Annotation declared : element.getDeclaredAnnotations()) {
      // SB14 (CWE-862): a repeatable restriction written twice reaches us as its container,
      // which is no restriction itself - the element used to scan as unrestricted.
      Optional<Class<? extends Annotation>> repeated = repeatedRestrictionType(declared.annotationType());
      if (repeated.isPresent()) {
        throw new IllegalStateException("@" + repeated.get().getName() + " is repeated on "
            + element + " (container @" + declared.annotationType().getName() + "); "
            + ONE_RESTRICTION_ONLY);
      }
      if (isRestriction(declared)) {
        list.add(declared);
      }
      // JS-SEC-154 (CWE-862): a composed annotation - an annotation type that itself carries a
      // restriction, e.g. `@RequiresRole("ADMIN") @interface AdminOnly` - used to compile and
      // then protect nothing, because only annotations carrying @JCustosAnnotation directly
      // were recognised. The restriction declared on the annotation type is resolved one level
      // deep and counts like a restriction written on the element itself, so the "more than
      // one restriction" rule below covers every combination: two restrictions on the composed
      // type, a composed annotation next to a direct one, or two composed annotations.
      for (Annotation meta : declared.annotationType().getDeclaredAnnotations()) {
        if (isRestriction(meta)) {
          list.add(meta);
          continue;
        }
        Optional<Class<? extends Annotation>> repeatedMeta = repeatedRestrictionType(meta.annotationType());
        if (repeatedMeta.isPresent()) {
          // SB14: the composed type carries the restriction repeatedly, as a container.
          throw new IllegalStateException("@" + declared.annotationType().getName() + " on "
              + element + " carries @" + repeatedMeta.get().getName() + " repeatedly (container @"
              + meta.annotationType().getName() + "); " + ONE_RESTRICTION_ONLY);
        }
        if (composesRestriction(meta.annotationType(), new HashSet<>())) {
          // A restriction two or more levels away is not resolved. Answering "no
          // restriction" would open the element; failing closed is the only safe answer.
          throw new IllegalStateException("@" + declared.annotationType().getName()
              + " on " + element + " carries @" + meta.annotationType().getName()
              + ", which composes a restriction itself; a composed restriction is resolved"
              + " one level deep only. Put the restriction on @"
              + declared.annotationType().getSimpleName() + " directly.");
        }
      }
    }

    return switch (list.size()) {
      case 0 -> Optional.empty();
      case 1 -> {
        Annotation annotation = list.getFirst();
        JCustosAnnotation navAnno = annotation.annotationType()
            .getAnnotation(JCustosAnnotation.class);
        Class<?> evaluatorClass = navAnno.value();
        var pair = new AnnotationAccessEvaluatorPair<>(annotation, evaluatorClass);
        yield Optional.of(pair);
      }
      default -> throw new IllegalStateException(
          "More than one @JCustosAnnotation is not allowed on " + element);
    };
  }

  /** The remedy every SB14 message ends with. */
  private static final String ONE_RESTRICTION_ONLY = "an element may carry one restriction"
      + " only, however it is written. Combine the values in one annotation (e.g. an array"
      + " attribute).";

  /**
   * SB14: per annotation type, the repeatable annotation type it is the container of - the
   * structural part of {@link #repeatedRestrictionType}, which depends on nothing but the
   * type. A {@link ClassValue} keeps the cache from pinning the class loader of an
   * application annotation.
   */
  private static final ClassValue<Optional<Class<? extends Annotation>>> CONTAINED =
      new ClassValue<>() {
        @Override
        protected Optional<Class<? extends Annotation>> computeValue(Class<?> type) {
          return containedRepeatable(type);
        }
      };

  /**
   * SB14 (CWE-862): the restriction type {@code type} is the container of, if it is one.
   * {@code type} is a container of {@code T} when its {@code value()} returns {@code T[]}
   * and {@code T} is {@link Repeatable @Repeatable} with {@code type} as its container -
   * the form the compiler stores for an annotation written more than once. Only a container
   * of a restriction, or of an annotation that composes one, is reported.
   */
  private static Optional<Class<? extends Annotation>> repeatedRestrictionType(
      Class<? extends Annotation> type) {
    return CONTAINED.get(type)
        .filter(contained -> isRestrictionType(contained)
            || composesRestriction(contained, new HashSet<>()));
  }

  /** The structural container check behind {@link #CONTAINED}. */
  private static Optional<Class<? extends Annotation>> containedRepeatable(Class<?> type) {
    if (!type.isAnnotation()) {
      return Optional.empty();
    }
    Class<?> returnType;
    try {
      returnType = type.getDeclaredMethod("value").getReturnType();
    } catch (NoSuchMethodException noValue) {
      return Optional.empty();
    }
    Class<?> component = returnType.getComponentType();
    if (component == null || !component.isAnnotation()) {
      return Optional.empty();
    }
    Repeatable repeatable = component.getAnnotation(Repeatable.class);
    if (repeatable == null || repeatable.value() != type) {
      return Optional.empty();
    }
    return Optional.of(component.asSubclass(Annotation.class));
  }

  private static boolean isRestriction(Annotation annotation) {
    return isRestrictionType(annotation.annotationType());
  }

  /**
   * Whether {@code type} is a restriction annotation type: {@link JCustosAnnotation} on it
   * names an evaluator the enforcement paths can run. A binding declared
   * {@link JCustosAnnotation.Kind#ADVICE} - core's {@code @PropagateToken} names a
   * token-propagation advisor - is not a restriction.
   *
   * <p>SL021 (CWE-1188, CWE-862): a {@link JCustosAnnotation.Kind#RESTRICTION} binding to a
   * class that is neither an {@link AccessEvaluator} nor an {@link AuthorizationEvaluator} used
   * to count as "no restriction", so a restriction annotation bound to the wrong class left the
   * element open - and outside deny-by-default as well. It is refused with
   * {@link IllegalStateException}, directly and in a composed annotation alike.
   *
   * @throws IllegalStateException when the binding is a restriction without an evaluator
   */
  private static boolean isRestrictionType(Class<? extends Annotation> type) {
    JCustosAnnotation binding = type.getAnnotation(JCustosAnnotation.class);
    if (binding == null || binding.kind() == JCustosAnnotation.Kind.ADVICE) {
      return false;
    }
    Class<?> bound = binding.value();
    if (AccessEvaluator.class.isAssignableFrom(bound)
        || AuthorizationEvaluator.class.isAssignableFrom(bound)) {
      return true;
    }
    throw new IllegalStateException(MISBOUND_RESTRICTION.formatted(type.getName(),
        bound.getName()));
  }

  /**
   * SL021: the message for a restriction binding without an evaluator; {@code %1$s} is the
   * annotation type, {@code %2$s} the bound class.
   */
  static final String MISBOUND_RESTRICTION = "@%1$s is bound to %2$s, which is neither an "
      + "AccessEvaluator nor an AuthorizationEvaluator; implement one of them, or mark the "
      + "binding as non-restricting with @JCustosAnnotation(value = ..., kind = "
      + "JCustosAnnotation.Kind.ADVICE)";

  /**
   * Whether an annotation of {@code type} brings a restriction with it at any depth: a
   * restriction annotation on {@code type}, an annotation on {@code type} that composes
   * one in turn, or a container of either (SB14). {@code visited} breaks the cycles
   * annotation types may form ({@code @Documented} is documented).
   */
  private static boolean composesRestriction(Class<? extends Annotation> type,
      Set<Class<?>> visited) {
    if (!visited.add(type)) {
      return false;
    }
    for (Annotation meta : type.getDeclaredAnnotations()) {
      if (isRestriction(meta) || composesRestriction(meta.annotationType(), visited)) {
        return true;
      }
      Optional<Class<? extends Annotation>> contained = CONTAINED.get(meta.annotationType());
      if (contained.isPresent() && (isRestrictionType(contained.get())
          || composesRestriction(contained.get(), visited))) {
        return true;
      }
    }
    return false;
  }
}
