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
package eu.jsentinel.jcustos.processor;

import com.squareup.javapoet.AnnotationSpec;
import com.squareup.javapoet.ArrayTypeName;
import com.squareup.javapoet.ClassName;
import com.squareup.javapoet.CodeBlock;
import com.squareup.javapoet.FieldSpec;
import com.squareup.javapoet.JavaFile;
import com.squareup.javapoet.MethodSpec;
import com.squareup.javapoet.ParameterizedTypeName;
import com.squareup.javapoet.TypeName;
import com.squareup.javapoet.TypeSpec;
import com.squareup.javapoet.WildcardTypeName;
import com.svenruppert.proxybuilder.annotations.ProxyBuilderOptions;
import com.svenruppert.proxybuilder.annotations.SkipProxy;
import com.svenruppert.proxybuilder.proxy.generated.BasicStaticProxyAnnotationProcessor;
import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;
import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;
import eu.jsentinel.jcustos.authorization.annotations.RequiresAllPermissions;
import eu.jsentinel.jcustos.authorization.annotations.RequiresAnyPermission;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPolicy;
import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
import eu.jsentinel.jcustos.authorization.annotations.Secured;
import eu.jsentinel.jcustos.authorization.api.AccessEvaluator;
import eu.jsentinel.jcustos.authorization.api.AuthorizationEvaluator;

import javax.annotation.processing.FilerException;
import javax.annotation.processing.RoundEnvironment;
import javax.lang.model.element.AnnotationMirror;
import javax.lang.model.element.AnnotationValue;
import javax.lang.model.element.Element;
import javax.lang.model.element.ElementKind;
import javax.lang.model.element.ExecutableElement;
import javax.lang.model.element.Modifier;
import javax.lang.model.element.TypeElement;
import javax.lang.model.element.VariableElement;
import javax.lang.model.type.ArrayType;
import javax.lang.model.type.DeclaredType;
import javax.lang.model.type.ExecutableType;
import javax.lang.model.type.TypeKind;
import javax.lang.model.type.TypeMirror;
import javax.lang.model.util.ElementFilter;
import javax.lang.model.util.Elements;
import javax.tools.Diagnostic;
import javax.tools.FileObject;
import javax.tools.JavaFileObject;
import javax.tools.StandardLocation;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.Writer;
import java.lang.annotation.Repeatable;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.ListIterator;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Generates a {@code <Type>Secured} wrapper subclass for each
 * {@link Secured @Secured}-annotated concrete class. The wrapper
 * inherits from the original, overrides every public, non-final,
 * non-static method, and inserts a
 * {@link eu.jsentinel.jcustos.authorization.api.JCustosEnforcer JCustosEnforcer}
 * pre-check ahead of the {@code super.<method>(...)} delegate of
 * <em>every</em> overridden method.
 *
 * <p><strong>SB13 (CWE-778).</strong> Since 00.84.30 every overridden
 * method is guarded by
 * {@link eu.jsentinel.jcustos.authorization.api.JCustosEnforcer#enforce(java.lang.reflect.Method, Class)
 * JCustosEnforcer.enforce(Method, Class)} - the very call the run-time
 * sibling {@code SecuredProxy} makes -, so both paths decide and audit a
 * call alike: one {@code AccessGranted} or {@code AccessDenied} under the
 * route {@code <@Secured class>#<method>}. Until then a single
 * {@link RequiresPermission}, {@link RequiresAllPermissions},
 * {@link RequiresAnyPermission} or {@link RequiresRole} was lowered natively,
 * into {@code JCustosEnforcer.requirePermission(..)},
 * {@code requireAllPermissions(..)}, {@code requireAnyPermission(..)},
 * {@code requireRole(..)} or {@code requireAnyRole(..)}. Those explicit checks
 * audit a refusal only, under a route such as {@code requireRole:ADMIN} that
 * names neither class nor method, so the wrapper left a different trail than
 * the proxy for the same annotation. A wrapper generated before 00.84.30
 * keeps its explicit calls until it is recompiled.
 *
 * <p><strong>SB11 (CWE-863, CWE-778).</strong> {@link RequiresPolicy} was
 * lowered into {@code JCustosEnforcer.requirePolicy(String)} until 00.84.30,
 * which evaluated the policy with the operation {@code "invoke"} and the
 * policy name as resource name, and published no {@code PolicyEvaluated}
 * audit event - a policy that looks at the operation decided differently
 * from {@code SecuredProxy}. Through {@code enforce(Method, Class)} the policy
 * sees the method name as operation and the {@code @Secured} class as
 * resource name, and the decision is audited. {@code SecuredProxy.wrap} names
 * the interface as resource instead; a policy that checks the resource name
 * has to accept both names.
 *
 * <p><strong>JS-SEC-156 (CWE-862, CWE-1068).</strong> Since 00.84.00 the
 * generic call covers what the native mapping did not:
 * <ul>
 *   <li>a restriction annotation that was never lowered natively:
 *       {@link eu.jsentinel.jcustos.authorization.annotations.ProtectedBy @ProtectedBy}
 *       and any consumer-defined annotation that is meta-annotated with
 *       {@link JCustosAnnotation @JCustosAnnotation};</li>
 *   <li>a restriction the processor cannot pin down at compile time: one
 *       inherited from a superclass or an interface, one that applies
 *       to a method declared in a supertype, one written on a supertype
 *       declaration the method overrides or implements without repeating it
 *       (JS-SEC-159), and a composed restriction - an annotation whose type
 *       carries the restriction (JS-SEC-154);</li>
 *   <li>a method without any restriction - the call is a no-op under
 *       allow-by-omission and denies under deny-by-default (JS-SEC-081)
 *       unless the method or its class carries
 *       {@link PublicRoute @PublicRoute}.</li>
 * </ul>
 * The wrapper resolves the {@link java.lang.reflect.Method} once, in a
 * static field of the generated class; a method that cannot be resolved
 * fails the class initialisation with an {@link IllegalStateException}
 * instead of leaving the call unguarded.
 *
 * <p><strong>JS-SEC-159 (CWE-862).</strong> A restriction on an interface or
 * superclass method that the {@code @Secured} class overrides without
 * repeating it is enforced through that generic call: the run-time scanner
 * looks for it after the class-level restriction (JS-SEC-114), and the
 * wrapper hands the overriding method and the {@code @Secured} class to the
 * same enforcer. {@code SecuredWrapperParityTest} pins wrapper and
 * {@code SecuredProxy} to the same decision for these cases. The run-time
 * scanner is the reference: a class-level restriction of the
 * {@code @Secured} class, declared or inherited, takes precedence over the
 * restriction of the overridden declaration, and {@link PublicRoute @PublicRoute}
 * on the overriding method is the opt-out.
 *
 * <p>Method-level annotations take precedence over class-level
 * annotations (one enforcer call per generated method). At most one
 * restriction annotation may appear on any single element — more than
 * one raises a {@code processing/multiple-security-annotations} compile
 * error (R031), matching the runtime scanner contract. A restriction
 * annotation declared {@link Repeatable @Repeatable} and written twice is
 * stored by the compiler as one container annotation; since 00.84.30 (SB14)
 * every element of such a container counts, so a repeated restriction - and
 * a hand-written container, even with a single element - is a
 * {@code processing/multiple-security-annotations} error too, on the element
 * itself and on a composed annotation type alike. The run-time scanner
 * refuses the same forms.
 *
 * <p>A restriction annotation on a method the wrapper does not override
 * is a {@code processing/unenforceable-security-annotation} compile
 * error: a {@code final}, {@code static} or {@code private} method, a
 * {@code protected} or package-private one, an {@link Object} method,
 * and a method excluded through {@link SkipProxy @SkipProxy} or
 * {@link ProxyBuilderOptions#excludeMethodNames()}. Before JS-SEC-156
 * such a method was left out of the wrapper without a word. The generic
 * {@code final}/{@code private}/{@code static} diagnostics of the
 * underlying {@code com.svenruppert:proxybuilder} base processor remain
 * in place alongside.
 *
 * <p>Since 00.84.00 the same holds for a restriction the method does not
 * carry itself but that the run-time scanner applies to it: one written
 * on a supertype declaration the method overrides or implements, and -
 * for a public instance method - the class-level restriction of the
 * {@code @Secured} class. The wrapper runs such a method for every caller
 * while {@code SecuredProxy} and {@code JCustosEnforcer.enforce} deny it,
 * so it is a compile error too. A public instance method the wrapper does
 * not override and to which no restriction applies is reported as a
 * {@code processing/deny-by-default-not-applied} warning: deny-by-default
 * cannot cover it. {@link PublicRoute @PublicRoute} on the method is the
 * opt-out for both.
 *
 * <p>An annotation that {@link JCustosAnnotation @JCustosAnnotation} binds
 * with {@code kind = Kind.ADVICE} - core's {@code @PropagateToken} - is no
 * restriction, for the processor as for the run-time scanner: it neither
 * guards a method nor keeps deny-by-default from applying. The generated
 * {@code <Type>Secured} propagates no token; the propagation processor refuses
 * its unguarded {@code <Type>Propagating} wrapper for a {@code @Secured} class
 * with {@code propagation/secured-target} (SC069, since 00.87.00). Every other
 * binding is a restriction and must name an {@link AccessEvaluator} or
 * {@link AuthorizationEvaluator}; one that names another class fails the
 * compilation with {@code processing/restriction-without-evaluator} (SL021,
 * since 00.87.00 - before, it was ignored like advice, and the element it
 * was meant to guard stayed open). A restriction
 * composed more than one level deep ({@code @AdminOnly @interface
 * SuperAdmin}) is a {@code processing/nested-composed-security-annotation}
 * compile error: the run-time scanner resolves composition one level deep
 * and refuses anything deeper.
 *
 * <p><strong>SB43 (CWE-862, CWE-693).</strong> The run-time scanner reads
 * annotations through reflection and therefore sees only those with
 * {@code @Retention(RetentionPolicy.RUNTIME)}. A restriction annotation
 * without it - Java's default is {@code CLASS} - is visible to the processor
 * but not to {@code JCustosEnforcer}, so the generated guard would grant every
 * call under allow-by-omission. Every element of the walk is therefore checked:
 * the annotation written on it, the restriction a composed annotation carries,
 * and the container of a repeated one must all be retained at run time,
 * otherwise the compilation fails with
 * {@code processing/restriction-not-runtime-retained} and no wrapper is
 * generated. A binding the run-time scanner cannot see is not counted as a
 * restriction either, so the wrapper index never lists it as guarded.
 *
 * <p><strong>SB44 (CWE-862, CWE-390, CWE-636).</strong> The wrapper source is
 * written by this processor, not by the inherited proxybuilder logic, which
 * swallowed a refused write without a diagnostic. When the wrapper's name is
 * already taken in the compilation - a hand-written or left-over class of that
 * name, a stale generated wrapper among the compiler inputs, or a second
 * {@code @Secured} class with the same {@code @ProxyName} - the javac filer
 * refuses to create the file; the class that holds the name is then compiled
 * in place of the wrapper, without the guards. Since 00.84.30 such a refusal,
 * an I/O failure while writing, and a foreign type of the wrapper's name that
 * is not a wrapper this processor generated for the same source class all fail
 * the compilation with {@code processing/wrapper-not-written} at the
 * {@code @Secured} class. A wrapper of an earlier build that is only on the
 * class path (the class output of a build without {@code clean}) is not a
 * conflict: it is replaced. The wrapper index lists a class only after its
 * wrapper has been written, and names the wrapper actually written, so a
 * {@code @ProxyName} or suffix is reflected as well.
 *
 * <p><strong>SC021 (CWE-862, CWE-696).</strong> The wrapper is generated from the members
 * the {@code @Secured} class has in the round in which it is processed, and it cannot be
 * generated a second time. Lombok inserts members into a class while annotations are being
 * processed: {@code @Getter}, {@code @Setter}, {@code @Data} and their kin in the same round,
 * which is too late for this processor when Lombok runs after it;
 * {@code @lombok.experimental.Delegate} in a later round, in every order. A method inserted
 * after the wrapper was written is inherited by the wrapper without a guard. Since 00.87.00
 * every wrapper is checked again in each later round
 * and before the wrapper index is written: a public, overridable instance method whose erased
 * signature the wrapper does not override fails the compilation with
 * {@code processing/method-added-after-wrapper}, or with {@code processing/method-not-wrapped}
 * when it was present but left out by the base processor; such a class gets no index row. A
 * method left out by the base processor is found before the wrapper source is created, and
 * then no wrapper is written at all (SL125). Put
 * {@code lombok} before {@code jCustos-processor} in {@code <annotationProcessorPaths>}, and do
 * not use {@code @Delegate} on a {@code @Secured} class - write the delegating methods out, or
 * protect an interface through {@code SecuredProxy.wrap(...)}.
 *
 * <p><strong>SC102 (CWE-862, CWE-697).</strong> The base processor declares an inherited
 * method with the types of its declaration, not with those it has as a member of the
 * {@code @Secured} class: {@code handle(T)} of {@code Handler<T>} stays {@code handle(T)} in the
 * wrapper of {@code Svc extends Handler<Payload>}. When {@code T} also names a visible type, the
 * generated method compiled as an overload, and the inherited method ran without a guard while
 * the build, the coverage check of SC021 and the wrapper index reported it as protected. Since
 * 00.87.00 every generated method carries {@code @Override}, so a method that does not override
 * can no longer compile silently, and the signature of each inherited method is compared
 * before the wrapper is written:
 * <ul>
 *   <li>when its types as a member of the {@code @Secured} class differ from those of its
 *       declaration and no more-derived method of the type closure overrides it, the class fails
 *       with {@code processing/method-not-overridden} naming both signatures, and no wrapper and
 *       no index row are written - override the method in the {@code @Secured} class with the
 *       substituted signature, or guard the call through {@code SecuredProxy} or
 *       {@code JCustosEnforcer};</li>
 *   <li>when a more-derived method overrides it (a bridge case such as
 *       {@code implements Repo<String>} with {@code save(String)}), the surplus unsubstituted
 *       method and its guard field are left out of the wrapper; the override is wrapped and
 *       guards every call path, including the one through the generic supertype.</li>
 * </ul>
 * A substitution in the base processor itself is an upstream matter of proxybuilder.
 *
 * <p><strong>SL118 (CWE-862).</strong> The protection lives in the generated wrapper
 * only: the {@code @Secured} class itself runs its restricted methods for every caller, and
 * {@code @Secured} is source-retained, so nothing at run time tells the two apart. Since
 * 00.87.00 a public constructor of a concrete {@code @Secured} class - declared, or the implicit
 * default constructor of a public class - is reported as
 * {@code processing/source-class-instantiable}: a warning by default, an error with the
 * processor option {@code -Ajcustos.secured.strictConstruction=true}. Declare the constructors
 * {@code protected}; a {@code protected} constructor of the source class becomes a
 * {@code public} constructor of the wrapper, so the wrapper stays instantiable from any
 * package. A non-public constructor is not reported, and it is no complete protection: it keeps
 * only code in other packages from calling {@code new Type()}. Code in the same package can
 * still call it, and any code can create an anonymous subclass ({@code new Type() {}}) through
 * a {@code protected} constructor; both instances run the restricted methods without a check.
 * The subclass wrapper cannot close these paths, because it calls {@code super(...)} itself.
 * Keep {@code @Secured} classes in a package without other callers, or refuse such instances in
 * the constructor (RF11, since 00.87.00: the diagnostic and the documentation name both paths).
 *
 * <p>The generated class carries
 * {@code @GeneratedByProxyBuilder(...)} and
 * {@code @DelegatesTo(...)} from the {@code proxybuilder-annotations}
 * module; consumers of {@code jCustos-processor} pull that module as
 * a regular compile dependency so the markers resolve in their own
 * compile classpath.
 *
 * <p><strong>SL122 (CWE-1104).</strong> The {@code @GeneratedByProxyBuilder} marker is
 * run-time retained and lands in every wrapper class file. The proxybuilder base processor
 * fills its {@code date} with the wall-clock time of the compilation and its
 * {@code proxyBuilderVersion} with a literal of the annotations artefact that went stale
 * ({@code 00.11.00} in 00.11.01), so no two builds of a {@code @Secured} class produced the
 * same wrapper, and a rebuild could not confirm the very classes that enforce the checks.
 * Since 00.87.00 the marker is rewritten before the wrapper is written: it carries no time
 * stamp ({@code date()} is {@code ""}, the default of the element), and
 * {@code proxyBuilderVersion} is the version of the base processor read from the Maven
 * metadata of its jar - the value the wrapper index names. The wrapper source and class
 * file depend on the source class and the processor path only.
 */
public final class SecuredAnnotationProcessor
    extends BasicStaticProxyAnnotationProcessor<Secured> {

  private static final ClassName ENFORCER = ClassName.get(
      "eu.jsentinel.jcustos.authorization.api", "JCustosEnforcer");

  // JS-SEC-156 (CWE-862): diagnostics and generated member names of the generic guard.
  private static final String DIAG_UNENFORCEABLE =
      "processing/unenforceable-security-annotation";
  private static final String DIAG_NO_DENY_BY_DEFAULT =
      "processing/deny-by-default-not-applied";
  private static final String DIAG_NESTED_COMPOSITION =
      "processing/nested-composed-security-annotation";
  // SB43 (CWE-862): a restriction the run-time scanner cannot see through reflection.
  private static final String DIAG_NOT_RUNTIME_RETAINED =
      "processing/restriction-not-runtime-retained";
  // SL021 (CWE-1188, CWE-862): a restriction binding to a class that is no evaluator.
  private static final String DIAG_RESTRICTION_WITHOUT_EVALUATOR =
      "processing/restriction-without-evaluator";
  // SL021: the attribute of @JCustosAnnotation that marks a binding as advice, and its value.
  private static final String ATTRIBUTE_KIND = "kind";
  private static final String KIND_ADVICE = JCustosAnnotation.Kind.ADVICE.name();
  // SB44 (CWE-862, CWE-636): the wrapper source could not be written, so another class of its
  // name would be compiled in its place.
  private static final String DIAG_WRAPPER_NOT_WRITTEN = "processing/wrapper-not-written";
  // SC021 (CWE-862, CWE-696): a public, overridable method of the @Secured class that the
  // written wrapper does not override - one another processor such as Lombok added after the
  // wrapper had been generated, and one the base processor left out although it was present.
  private static final String DIAG_METHOD_ADDED_AFTER_WRAPPER =
      "processing/method-added-after-wrapper";
  private static final String DIAG_METHOD_NOT_WRAPPED = "processing/method-not-wrapped";
  // SC102 (CWE-862, CWE-697): an inherited method of a generic supertype whose signature the
  // base processor prints unsubstituted, so the generated method would be an overload.
  static final String DIAG_METHOD_NOT_OVERRIDDEN = "processing/method-not-overridden";
  // SL118 (CWE-862): a @Secured class that any caller can instantiate directly, bypassing the
  // generated wrapper, and the processor option that turns this warning into an error.
  static final String DIAG_SOURCE_CLASS_INSTANTIABLE = "processing/source-class-instantiable";
  static final String OPTION_STRICT_CONSTRUCTION = "jcustos.secured.strictConstruction";
  private static final String GENERATED_MARKER =
      "com.svenruppert.proxybuilder.annotations.GeneratedByProxyBuilder";
  private static final String GENERATED_MARKER_PROCESSOR = "processor";
  private static final String GENERATED_MARKER_SOURCE_CLASS = "sourceClass";
  // SL122 (CWE-1104): the members of the marker that the base processor fills from the clock
  // and from a stale literal; both are rewritten before the wrapper is written.
  private static final ClassName GENERATED_MARKER_TYPE = ClassName.bestGuess(GENERATED_MARKER);
  private static final String GENERATED_MARKER_DATE = "date";
  private static final String GENERATED_MARKER_VERSION = "proxyBuilderVersion";
  private static final String GUARD_FIELD_PREFIX = "JCUSTOS_GUARD_METHOD_";
  private static final String GUARD_RESOLVER = "jcustosGuardMethod";

  // V00.73: wrapper-index writer state. Must stay in sync with the
  // package-private eu.jsentinel.jcustos.dx.diagnostics.WrapperIndexFormat
  // class in jCustos-dx — that module's classes aren't visible here,
  // so the literals are duplicated and the reader matches by value.
  private static final String INDEX_RESOURCE_PATH =
      "META-INF/jcustos/generated-wrappers.idx";
  private static final String INDEX_MARKER_COMMENT =
      "# generated by jCustos-processor";
  private static final String INDEX_FIELD_SEPARATOR = ":";
  private static final String INDEX_METHOD_SEPARATOR = ",";
  private static final String INDEX_PROCESSOR_ID = "proxybuilder";
  // The proxybuilder version in the index is the one of the base processor that
  // generated the wrapper, read from the Maven metadata of its own jar - a literal
  // went stale with every proxybuilder update (it said 00.11.00 next to 00.11.01).
  private static final String PROXYBUILDER_POM_PROPERTIES =
      "META-INF/maven/com.svenruppert/proxybuilder/pom.properties";
  private static final String PROXYBUILDER_VERSION_KEY = "version";
  /** Written when the base processor's Maven metadata cannot be read. */
  static final String UNKNOWN_PROXYBUILDER_VERSION = "unknown";
  private static final String INDEX_PROXYBUILDER_VERSION = proxyBuilderVersion();
  // V00.74: optional sixth field — wrapper kind.
  private static final String INDEX_KIND_SECURED = "secured";

  /**
   * Per-source-FQN index entry of every wrapper written during this
   * compilation. Iteration order is alphabetical (TreeMap) so the
   * written file is deterministic across runs. SB44: an entry is added only
   * once the wrapper source has been written.
   */
  private final Map<String, IndexEntry> indexBySource = new TreeMap<>();

  /**
   * SB44: the source FQNs whose wrapper could not be written in this compilation;
   * an index row of an earlier compilation is dropped for them.
   */
  private final Set<String> unwrittenSources = new TreeSet<>();

  /** SB44: wrapper FQN to the source FQN it was written for, in this compilation. */
  private final Map<String, String> sourceByWrittenWrapper = new HashMap<>();

  /** The source FQN currently being processed; set by {@link #addClassLevelSpecs}. */
  private String currentSourceFqn;

  /**
   * The guarded method names of the wrapper currently being generated; they enter
   * {@link #indexBySource} only when the wrapper has been written (SB44).
   */
  private List<String> currentGuardedMethods = new ArrayList<>();

  /** Number of guard-method fields added to the wrapper currently being generated. */
  private int guardMethodCount;

  /**
   * SC021: the erased signatures of the methods the wrapper currently being generated
   * overrides; they enter {@link #writtenWrappers} when the wrapper has been written.
   */
  private List<String> currentWrappedSignatures = new ArrayList<>();

  /**
   * SC102: the methods of the wrapper currently being generated that would not override the
   * inherited method they stand for, each with the reason; a non-empty list keeps the wrapper
   * from being written.
   */
  private List<String> currentNotOverridden = new ArrayList<>();

  /**
   * SC102: the methods the base processor generated for an inherited generic method that a
   * more derived method of the type closure already overrides - a superfluous overload,
   * removed with its guard field before the wrapper is written.
   */
  private List<SuperfluousMethod> currentSuperfluous = new ArrayList<>();

  /** SC102: a generated method to drop, by name and printed parameter types, and its guard. */
  private record SuperfluousMethod(String name, List<String> parameterTypes, String guardField) {
  }

  /**
   * SC021: every wrapper written in this compilation, by source FQN. Only strings are kept:
   * the JSR 269 specification does not promise that an element stays valid beyond its round,
   * so the source class is resolved again by name in each later round.
   */
  private final Map<String, WrittenWrapper> writtenWrappers = new TreeMap<>();

  /** SC021: the members of written wrappers' source classes already checked for coverage. */
  private final Set<String> coverageChecked = new HashSet<>();

  /** Creates the processor. Loaded via {@code META-INF/services}. */
  public SecuredAnnotationProcessor() {
  }

  @Override
  public Class<Secured> responsibleFor() {
    return Secured.class;
  }

  /**
   * The options of the base processor plus {@value #OPTION_STRICT_CONSTRUCTION} (SL118, since
   * 00.87.00). {@code @SupportedOptions} is not inherited, so the option is added here.
   */
  @Override
  public Set<String> getSupportedOptions() {
    Set<String> options = new TreeSet<>(super.getSupportedOptions());
    options.add(OPTION_STRICT_CONSTRUCTION);
    return Set.copyOf(options);
  }

  /**
   * SL118 (CWE-862): a {@code protected} constructor of the {@code @Secured} class becomes a
   * {@code public} constructor of the wrapper, so the recommended pattern - only the wrapper
   * can be instantiated from outside the package - keeps the wrapper usable everywhere. Every
   * other modifier is taken over as the base processor takes it over.
   */
  @Override
  protected Set<Modifier> filterConstructorModifiers(Set<Modifier> modifiers) {
    Set<Modifier> filtered = EnumSet.noneOf(Modifier.class);
    filtered.addAll(super.filterConstructorModifiers(modifiers));
    if (filtered.remove(Modifier.PROTECTED)) {
      filtered.add(Modifier.PUBLIC);
    }
    return filtered;
  }

  /**
   * Generates the wrappers of this round, then (SC021) checks every wrapper written so far
   * against the current members of its source class - in every round, and in the last one
   * before the wrapper index is written, because another annotation processor such as Lombok
   * may add members to a class after its wrapper has been generated.
   */
  @Override
  public boolean process(Set<? extends TypeElement> annotations, RoundEnvironment roundEnv) {
    final boolean claimed = super.process(annotations, roundEnv);
    verifyWrittenWrappersStillCover();
    if (roundEnv.processingOver()) {
      writeIndex();
    }
    return claimed;
  }

  @Override
  protected void addClassLevelSpecs(TypeElement typeElement, RoundEnvironment roundEnv) {
    // JCustosEnforcer is a static facade — no instance field or
    // builder method is added to the generated wrapper here (the static
    // guard-method fields of JS-SEC-156 are added per method, on demand).
    // The hook is used to capture the FQN of the class being processed so
    // that index entries can be attributed to it later.
    currentSourceFqn = typeElement.getQualifiedName().toString();
    currentGuardedMethods = new ArrayList<>();
    currentWrappedSignatures = new ArrayList<>();
    currentNotOverridden = new ArrayList<>();
    currentSuperfluous = new ArrayList<>();
    guardMethodCount = 0;
    // R031: a class carrying more than one security annotation is a configuration
    // error — the dropped constraint would otherwise be silently unenforced.
    verifyAtMostOneSecurityAnnotation(typeElement);
    // BL02 (V00.81): an empty constraint must fail the build, not the request.
    verifyNoEmptySecurityAnnotation(typeElement);
    // SL118 (CWE-862): the source class itself runs every method without a check.
    verifySourceClassNotInstantiable(typeElement);
  }

  /**
   * SL118 (CWE-862): the protection of a {@code @Secured} class lives only in its generated
   * wrapper; the source class runs its restricted methods without any check, and nothing at
   * run time tells the two apart ({@code @Secured} is source-retained). A public constructor of
   * a concrete {@code @Secured} class - declared, or the implicit default constructor of a
   * public class - lets any code, a DI container or {@code ServiceLoader} instantiate the
   * unguarded class. Each one is reported as {@code processing/source-class-instantiable}: a
   * warning by default, an error with {@code -Ajcustos.secured.strictConstruction=true}.
   *
   * <p>RF11: a {@code protected} or package-private constructor is not reported, and the message
   * does not present it as complete protection - code in the same package and an anonymous
   * subclass ({@code new Type() {}}) still create an unguarded instance, and the subclass wrapper
   * cannot rule that out because it calls {@code super(...)} itself.</p>
   */
  private void verifySourceClassNotInstantiable(TypeElement securedType) {
    if (securedType.getModifiers().contains(Modifier.ABSTRACT)) {
      return;
    }
    Diagnostic.Kind kind = Boolean.parseBoolean(
        processingEnv.getOptions().get(OPTION_STRICT_CONSTRUCTION))
        ? Diagnostic.Kind.ERROR
        : Diagnostic.Kind.WARNING;
    for (ExecutableElement constructor
        : ElementFilter.constructorsIn(securedType.getEnclosedElements())) {
      if (!constructor.getModifiers().contains(Modifier.PUBLIC)) {
        continue;
      }
      boolean implicit = processingEnv.getElementUtils().getOrigin(constructor)
          == Elements.Origin.MANDATED;
      messager.printMessage(kind,
          DIAG_SOURCE_CLASS_INSTANTIABLE + ": " + securedType.getSimpleName() + " has a public "
              + (implicit ? "implicit default constructor" : "constructor")
              + ", so it can be instantiated without its generated wrapper and its restricted "
              + "methods then run without any check. Declare the constructors of the @Secured "
              + "class protected - the wrapper's constructors stay public - and instantiate "
              + "only the generated wrapper. A protected constructor keeps only code in other "
              + "packages from calling it: code in the same package and an anonymous subclass "
              + "(new " + securedType.getSimpleName() + "() {}) still create an unguarded "
              + "instance, so keep the class in a package without other callers or refuse "
              + "instances that are not the wrapper in its constructor.",
          implicit ? securedType : constructor);
    }
  }

  @Override
  protected CodeBlock defineMethodImplementation(ExecutableElement methodElement,
                                                 String methodName,
                                                 TypeElement typeElementTargetClass) {
    CodeBlock.Builder body = CodeBlock.builder();

    // R031: reject a method that carries more than one security annotation
    // before lowering it, so a dropped constraint cannot go unenforced.
    verifyAtMostOneSecurityAnnotation(methodElement);
    // BL02 (V00.81): an empty constraint must fail the build, not the request.
    verifyNoEmptySecurityAnnotation(methodElement);

    boolean guarded = emitGuard(body, methodElement, typeElementTargetClass);
    if (guarded && currentSourceFqn != null && !currentGuardedMethods.contains(methodName)) {
      currentGuardedMethods.add(methodName);
    }
    // SC021: the signature, not the name, decides whether an overload is covered.
    currentWrappedSignatures.add(signatureKey(typeElementTargetClass, methodElement));
    // SC102: the generated method must override the one it stands for. Where a more derived
    // method already overrides the inherited one, the generated copy is a superfluous overload
    // and is dropped; otherwise the wrapper is refused.
    Optional<String> notOverridden = notOverriddenBecause(methodElement, typeElementTargetClass);
    if (notOverridden.isPresent()) {
      if (overriddenWithinClosure(methodElement, typeElementTargetClass)) {
        currentSuperfluous.add(new SuperfluousMethod(methodName,
            printedParameterTypes(methodElement), GUARD_FIELD_PREFIX + (guardMethodCount - 1)));
      } else {
        currentNotOverridden.add(notOverridden.get());
      }
    }

    String paramList = methodElement.getParameters().stream()
        .map(p -> p.getSimpleName().toString())
        .collect(Collectors.joining(", "));

    TypeMirror returnType = methodElement.getReturnType();
    if (returnType.getKind() == TypeKind.VOID) {
      body.addStatement("super.$L($L)", methodName, paramList);
    } else {
      body.addStatement("return super.$L($L)", methodName, paramList);
    }

    return body.build();
  }

  /**
   * SC102 (CWE-862, CWE-697): every generated method carries {@code @Override}. The proxybuilder
   * base processor copies the signature of an inherited method as it is declared in the
   * supertype, not as a member of the {@code @Secured} class, and sets no {@code @Override}; a
   * class type variable whose name resolves to a visible type ({@code Handler<Message>} with a
   * class {@code Message} in the same package) then compiled as an overload, and the inherited
   * method ran without the guard. With {@code @Override} javac refuses every generated method
   * that overrides nothing, whatever the cause.
   */
  @Override
  protected MethodSpec.Builder defineDelegatorMethodSpec(ExecutableElement methodElement,
                                                        String methodName2Delegate,
                                                        CodeBlock codeBlock) {
    return super.defineDelegatorMethodSpec(methodElement, methodName2Delegate, codeBlock)
        .addAnnotation(Override.class);
  }

  /**
   * SC102 (CWE-862, CWE-697): why the method generated for {@code method} would not override
   * it. The base processor prints parameter, return and exception types from the declaration in
   * the supertype; as a member of {@code securedType} a class type variable of a generic
   * supertype is substituted. When the two forms differ, the generated method is an overload
   * (or does not compile) and the inherited method would run without the guard.
   *
   * @return the reason, or empty when the printed signature is the member signature
   */
  private Optional<String> notOverriddenBecause(ExecutableElement method, TypeElement securedType) {
    ExecutableType member;
    try {
      member = (ExecutableType) typeUtils.asMemberOf((DeclaredType) securedType.asType(), method);
    } catch (IllegalArgumentException | ClassCastException notAMember) {
      return Optional.empty();
    }
    List<String> printedParameters = printedParameterTypes(method);
    List<String> memberParameters = member.getParameterTypes().stream()
        .map(type -> TypeName.get(type).toString()).toList();
    boolean same = printedParameters.equals(memberParameters)
        && TypeName.get(method.getReturnType()).toString()
        .equals(TypeName.get(member.getReturnType()).toString())
        && method.getThrownTypes().stream().map(type -> TypeName.get(type).toString()).toList()
        .equals(member.getThrownTypes().stream().map(type -> TypeName.get(type).toString())
            .toList());
    if (same) {
      return Optional.empty();
    }
    TypeElement owner = (TypeElement) method.getEnclosingElement();
    String name = method.getSimpleName().toString();
    return Optional.of(owner.getQualifiedName() + "#" + name
        + printedParameters.stream().collect(Collectors.joining(", ", "(", ")"))
        + " is inherited from a generic supertype; as a member of "
        + securedType.getQualifiedName() + " its signature is " + name
        + memberParameters.stream().collect(Collectors.joining(", ", "(", ")"))
        + ", but the generated wrapper would declare it with the unsubstituted types and could "
        + "not override it, so the restriction would not apply");
  }

  /** SC102: the parameter types of {@code method} as the base processor prints them. */
  private static List<String> printedParameterTypes(ExecutableElement method) {
    return method.getParameters().stream()
        .map(parameter -> TypeName.get(parameter.asType()).toString()).toList();
  }

  /**
   * SC102: whether another method of the type closure of {@code securedType} overrides
   * {@code method}; the wrapper then overrides that one, and the inherited declaration needs no
   * method of its own.
   */
  private boolean overriddenWithinClosure(ExecutableElement method, TypeElement securedType) {
    for (TypeElement type : typeClosure(securedType)) {
      for (ExecutableElement candidate : ElementFilter.methodsIn(type.getEnclosedElements())) {
        if (!candidate.equals(method) && elementUtils.overrides(candidate, method, securedType)) {
          return true;
        }
      }
    }
    return false;
  }

  /**
   * SC102: removes the superfluous overloads recorded for the wrapper about to be written,
   * together with their guard fields.
   */
  private void dropSuperfluousMethods(TypeSpec.Builder typeSpecBuilder) {
    for (SuperfluousMethod superfluous : currentSuperfluous) {
      typeSpecBuilder.methodSpecs.removeIf(spec -> spec.name.equals(superfluous.name())
          && spec.parameters.stream().map(parameter -> parameter.type.toString()).toList()
          .equals(superfluous.parameterTypes()));
      typeSpecBuilder.fieldSpecs.removeIf(spec -> spec.name.equals(superfluous.guardField()));
    }
  }

  /**
   * SC102: reports each method of the wrapper about to be written that would not override the
   * inherited method it stands for, as a compile error at the {@code @Secured} class; the
   * wrapper is not written and the class gets no row in the wrapper index.
   */
  private Optional<TypeSpec> methodsNotOverridden(String wrapperFqn, TypeElement source) {
    String sourceFqn = source.getQualifiedName().toString();
    for (String reason : currentNotOverridden) {
      messager.printMessage(Diagnostic.Kind.ERROR,
          DIAG_METHOD_NOT_OVERRIDDEN + ": " + reason + ". The wrapper " + wrapperFqn
              + " is not generated. Override the method in " + source.getSimpleName()
              + " with the substituted signature (the wrapper then overrides that override), "
              + "or guard the call explicitly through SecuredProxy or JCustosEnforcer.",
          source);
    }
    indexBySource.remove(sourceFqn);
    unwrittenSources.add(sourceFqn);
    return Optional.empty();
  }

  /**
   * SB44 (CWE-862, CWE-390, CWE-636): writes the wrapper source itself instead of
   * leaving it to the proxybuilder base processor, whose {@code writeDefinedClass}
   * swallows a {@link FilerException} and only logs an {@link IOException} - the
   * build stayed green while a class of the wrapper's name was compiled in place of
   * the wrapper. The file is built exactly as the base processor builds it.
   *
   * <p>Before the write, the name is checked: a wrapper of the same name already
   * written in this compilation (a duplicate {@code @ProxyName}) and a type of that
   * name that is not a wrapper this processor generated for the same source class
   * are refused. A refused or failed write is the compile error
   * {@code processing/wrapper-not-written} at the {@code @Secured} class, and the
   * class gets no row in the wrapper index. Only a written wrapper enters the index,
   * under the name it was written with.
   *
   * @return the written type, or {@link Optional#empty()} when no wrapper was written
   */
  @Override
  protected Optional<TypeSpec> writeDefinedClass(String pkgName, TypeSpec.Builder typeSpecBuilder) {
    normalizeGeneratedMarker(typeSpecBuilder);
    dropSuperfluousMethods(typeSpecBuilder);
    TypeSpec typeSpec = typeSpecBuilder.build();
    JavaFile.Builder javaFileBuilder = JavaFile.builder(pkgName, typeSpec)
        .skipJavaLangImports(true);
    addStaticImports(javaFileBuilder);
    JavaFile javaFile = javaFileBuilder.build();
    String wrapperFqn = javaFile.packageName.isEmpty()
        ? typeSpec.name
        : javaFile.packageName + "." + typeSpec.name;
    TypeElement source = actualProcessedTypeElement;

    if (source != null && !currentNotOverridden.isEmpty()) {
      return methodsNotOverridden(wrapperFqn, source);
    }
    Optional<String> conflict = nameConflict(wrapperFqn, source);
    if (conflict.isPresent()) {
      return wrapperNotWritten(wrapperFqn, source, conflict.get());
    }
    if (source != null && !coversBeforeWrite(wrapperFqn, source)) {
      return Optional.empty();
    }
    try {
      JavaFileObject file = source == null
          ? filer.createSourceFile(wrapperFqn)
          : filer.createSourceFile(wrapperFqn, source);
      try (Writer writer = file.openWriter()) {
        javaFile.writeTo(writer);
      }
    } catch (FilerException refused) {
      return wrapperNotWritten(wrapperFqn, source, refusalCause(wrapperFqn, source, refused));
    } catch (IOException failed) {
      return wrapperNotWritten(wrapperFqn, source,
          "the source file could not be written: " + failed.getMessage());
    }
    if (source != null) {
      String sourceFqn = source.getQualifiedName().toString();
      sourceByWrittenWrapper.put(wrapperFqn, sourceFqn);
      unwrittenSources.remove(sourceFqn);
      indexBySource.put(sourceFqn, new IndexEntry(wrapperFqn, List.copyOf(currentGuardedMethods)));
      writtenWrappers.put(sourceFqn, new WrittenWrapper(wrapperFqn,
          Set.copyOf(currentWrappedSignatures), memberKeys(source)));
    }
    return Optional.of(typeSpec);
  }

  /**
   * SL122 (CWE-1104): rewrites the {@code @GeneratedByProxyBuilder} marker the base processor
   * put on the wrapper - without the {@code date} of the compilation, and with the
   * proxybuilder version of the processor path instead of the stale literal of the
   * annotations artefact. The other members keep their values and their order.
   */
  private static void normalizeGeneratedMarker(TypeSpec.Builder typeSpecBuilder) {
    ListIterator<AnnotationSpec> annotations = typeSpecBuilder.annotations.listIterator();
    while (annotations.hasNext()) {
      AnnotationSpec marker = annotations.next();
      if (!GENERATED_MARKER_TYPE.equals(marker.type)) {
        continue;
      }
      AnnotationSpec.Builder normalized = AnnotationSpec.builder(GENERATED_MARKER_TYPE);
      boolean versionWritten = false;
      for (Map.Entry<String, List<CodeBlock>> member : marker.members.entrySet()) {
        String name = member.getKey();
        if (GENERATED_MARKER_DATE.equals(name)) {
          continue;
        }
        if (GENERATED_MARKER_VERSION.equals(name)) {
          normalized.addMember(name, "$S", INDEX_PROXYBUILDER_VERSION);
          versionWritten = true;
          continue;
        }
        for (CodeBlock value : member.getValue()) {
          normalized.addMember(name, value);
        }
      }
      if (!versionWritten) {
        normalized.addMember(GENERATED_MARKER_VERSION, "$S", INDEX_PROXYBUILDER_VERSION);
      }
      annotations.set(normalized.build());
    }
  }

  /**
   * SL125 (CWE-862, CWE-697): checks, before the wrapper source is created, that the wrapper
   * about to be written overrides every public, overridable method of the type closure of
   * {@code source}. The comparison runs on the erased signatures of the methods actually
   * passed to {@code defineMethodImplementation}, independent of the method filter of the
   * proxybuilder base processor: its duplicate detection compares printed parameter types, so
   * {@code <T extends Number> T pick(T)} and {@code <T extends CharSequence> T pick(T)} count as
   * one method and the second overload is left out. Each such method is reported as
   * {@code processing/method-not-wrapped}, and the wrapper is not written, so no class that
   * leaves a restricted overload unguarded is ever generated. The members found here count as
   * checked for the later SC021 rounds.
   *
   * @return {@code true} when the wrapper covers every member and may be written
   */
  private boolean coversBeforeWrite(String wrapperFqn, TypeElement source) {
    String sourceFqn = source.getQualifiedName().toString();
    WrittenWrapper candidate = new WrittenWrapper(wrapperFqn,
        Set.copyOf(currentWrappedSignatures), memberKeys(source));
    if (coversCurrentMembers(sourceFqn, source, candidate)) {
      return true;
    }
    indexBySource.remove(sourceFqn);
    unwrittenSources.add(sourceFqn);
    return false;
  }

  /**
   * SB44: the reason the wrapper must not be written under {@code wrapperFqn}, checked
   * before the write. A wrapper of an earlier build that this processor generated for
   * the same source class is not a conflict - on the class path it is replaced; among
   * the compiler inputs the filer refuses it, which {@link #refusalCause} reports.
   */
  private Optional<String> nameConflict(String wrapperFqn, TypeElement source) {
    String sourceFqn = source == null ? null : source.getQualifiedName().toString();
    String earlier = sourceByWrittenWrapper.get(wrapperFqn);
    if (earlier != null && !earlier.equals(sourceFqn)) {
      return Optional.of(duplicateNameCause(earlier));
    }
    TypeElement existing = elementUtils.getTypeElement(wrapperFqn);
    if (existing != null && source != null && !generatedFor(existing, source)) {
      return Optional.of("a type of that name already exists in this compilation, and it is not "
          + "a wrapper jCustos-processor generated for " + sourceFqn);
    }
    return Optional.empty();
  }

  /** SB44: why the filer refused to create the wrapper source, for the diagnostic. */
  private String refusalCause(String wrapperFqn, TypeElement source, FilerException refused) {
    String earlier = sourceByWrittenWrapper.get(wrapperFqn);
    if (earlier != null) {
      return duplicateNameCause(earlier);
    }
    TypeElement existing = elementUtils.getTypeElement(wrapperFqn);
    if (existing != null && source != null && generatedFor(existing, source)) {
      return "stale generated wrapper among the compiler inputs: it cannot be regenerated and "
          + "may lack guards for the current source class";
    }
    return "a type of that name already exists in this compilation (" + refused.getMessage() + ")";
  }

  private static String duplicateNameCause(String earlierSourceFqn) {
    return "the wrapper of @Secured " + earlierSourceFqn + " in this compilation already has "
        + "that name - give each @Secured class its own @ProxyName";
  }

  /**
   * SB44: whether {@code type} carries the {@code @GeneratedByProxyBuilder} marker of this
   * processor for {@code source}.
   */
  private boolean generatedFor(TypeElement type, TypeElement source) {
    String sourceBinaryName = elementUtils.getBinaryName(source).toString();
    for (AnnotationMirror mirror : type.getAnnotationMirrors()) {
      TypeElement annotationType = (TypeElement) mirror.getAnnotationType().asElement();
      if (!annotationType.getQualifiedName().contentEquals(GENERATED_MARKER)) {
        continue;
      }
      Object processor = annotationValue(mirror, GENERATED_MARKER_PROCESSOR);
      Object sourceClass = annotationValue(mirror, GENERATED_MARKER_SOURCE_CLASS);
      return getClass().getName().equals(processor) && sourceBinaryName.equals(sourceClass);
    }
    return false;
  }

  /**
   * SB44: reports a wrapper that was not written as a compile error at the
   * {@code @Secured} class and keeps the class out of the wrapper index.
   */
  private Optional<TypeSpec> wrapperNotWritten(String wrapperFqn, TypeElement source, String cause) {
    String sourceFqn = source == null ? "<unknown>" : source.getQualifiedName().toString();
    messager.printMessage(Diagnostic.Kind.ERROR,
        DIAG_WRAPPER_NOT_WRITTEN + ": the wrapper " + wrapperFqn + " for @Secured " + sourceFqn
            + " could not be generated (" + cause + "); the class of that name would be "
            + "compiled in its place without the guards. Remove it, exclude generated sources "
            + "from the compiler inputs (do not add target/generated-sources/annotations as a "
            + "source folder, do not check generated code in, build with clean), or give the "
            + "@Secured class a @ProxyName of its own.",
        source);
    if (source != null) {
      indexBySource.remove(sourceFqn);
      unwrittenSources.add(sourceFqn);
    }
    return Optional.empty();
  }

  /**
   * SC021 (CWE-862, CWE-696): checks every wrapper written in this compilation against the
   * current members of its source class. The proxybuilder base processor generates a wrapper
   * in the round in which the {@code @Secured} class is a root element, from the members the
   * class has at that moment, and the javac filer refuses to create the same source twice, so
   * the wrapper cannot be regenerated. Lombok and similar processors insert members into a
   * class during annotation processing - {@code @Getter}, {@code @Setter} and {@code @Data}
   * in the same round, {@code @Delegate} in a later one. Such a method is inherited by the
   * wrapper without an override and runs for every caller, while {@code SecuredProxy} and
   * {@code JCustosEnforcer.enforce} guard it.
   *
   * <p>Each public, overridable instance method of the type closure whose erased signature
   * the wrapper does not override is a compile error: one added after the wrapper had been
   * written is {@code processing/method-added-after-wrapper}, one that was present but left
   * out by the base processor {@code processing/method-not-wrapped}. A method added later that
   * the wrapper would not override anyway (excluded, protected, final ...) goes through the
   * same checks as a written one - an unenforceable restriction, a restriction composed too
   * deeply, one that is not retained at run time, or the deny-by-default warning. A source
   * class with such an error loses its row in the wrapper index. Each member is checked once.
   */
  private void verifyWrittenWrappersStillCover() {
    for (Map.Entry<String, WrittenWrapper> entry : writtenWrappers.entrySet()) {
      String sourceFqn = entry.getKey();
      TypeElement securedType = elementUtils.getTypeElement(sourceFqn);
      if (securedType == null) {
        continue;
      }
      if (!coversCurrentMembers(sourceFqn, securedType, entry.getValue())) {
        indexBySource.remove(sourceFqn);
        unwrittenSources.add(sourceFqn);
      }
    }
  }

  /**
   * SC021: compares the current members of {@code securedType} with what {@code written}
   * overrides, reporting every member not checked before.
   *
   * @return {@code false} when a member was reported as an error
   */
  private boolean coversCurrentMembers(String sourceFqn,
                                       TypeElement securedType,
                                       WrittenWrapper written) {
    Set<String> excludedNames = excludedMethodNames(securedType);
    List<ExecutableElement> moreDerived = new ArrayList<>();
    boolean covered = true;
    for (TypeElement type : typeClosure(securedType)) {
      for (ExecutableElement method : ElementFilter.methodsIn(type.getEnclosedElements())) {
        boolean overridden = moreDerived.stream()
            .anyMatch(derived -> elementUtils.overrides(derived, method, securedType));
        moreDerived.add(method);
        String memberKey = memberKey(type, securedType, method);
        if (overridden || !coverageChecked.add(sourceFqn + "|" + memberKey)) {
          continue;
        }
        boolean added = !written.membersAtWrite().contains(memberKey);
        if (added) {
          covered &= verifyNoNestedComposition(method);
          covered &= verifyRuntimeRetained(method);
          covered &= verifyEvaluatorBound(method);
        }
        Optional<String> reason = notWrappedBecause(method, excludedNames);
        if (reason.isPresent()) {
          if (added) {
            covered &= verifyLeftOutMethod(method, type, securedType, reason.get());
          }
          continue;
        }
        String signature = signatureKey(securedType, method);
        if (written.wrappedSignatures().contains(signature)) {
          continue;
        }
        covered = false;
        String member = securedType.getSimpleName() + "#" + signature;
        messager.printMessage(Diagnostic.Kind.ERROR, added
                ? DIAG_METHOD_ADDED_AFTER_WRAPPER + ": " + member + " was added to the @Secured "
                + "class after its wrapper " + written.wrapperFqn() + " had been generated "
                + "(another annotation processor such as Lombok ran later); it would run "
                + "unguarded. Put lombok before jCustos-processor in annotationProcessorPaths, "
                + "and do not use @Delegate on @Secured classes."
                : DIAG_METHOD_NOT_WRAPPED + ": " + member + " is public and overridable, but "
                + "the generated wrapper " + written.wrapperFqn() + " does not override it (the "
                + "proxybuilder base processor left it out, for example an overload whose "
                + "parameter types differ only in the bounds of a type variable); it would run "
                + "unguarded. Rename the overload, or guard the call explicitly through "
                + "JCustosEnforcer.",
            method);
      }
    }
    return covered;
  }

  /**
   * SC021: the key of {@code method} as a member of {@code securedType} - its name and the
   * erased parameter types it has there, so that an inherited generic method and its
   * override map to the same key, while overloads keep keys of their own.
   */
  private String signatureKey(TypeElement securedType, ExecutableElement method) {
    List<? extends TypeMirror> parameterTypes;
    try {
      parameterTypes = ((ExecutableType) typeUtils.asMemberOf(
          (DeclaredType) securedType.asType(), method)).getParameterTypes();
    } catch (IllegalArgumentException | ClassCastException notAMember) {
      parameterTypes = method.getParameters().stream().map(VariableElement::asType).toList();
    }
    return method.getSimpleName() + parameterTypes.stream()
        .map(parameterType -> typeUtils.erasure(parameterType).toString())
        .collect(Collectors.joining(",", "(", ")"));
  }

  /** SC021: the key of {@code method}, declared in {@code type}, among all members. */
  private String memberKey(TypeElement type, TypeElement securedType, ExecutableElement method) {
    return type.getQualifiedName() + "#" + signatureKey(securedType, method);
  }

  /** SC021: the keys of all methods of the type closure of {@code securedType}. */
  private Set<String> memberKeys(TypeElement securedType) {
    Set<String> keys = new HashSet<>();
    for (TypeElement type : typeClosure(securedType)) {
      for (ExecutableElement method : ElementFilter.methodsIn(type.getEnclosedElements())) {
        keys.add(memberKey(type, securedType, method));
      }
    }
    return Set.copyOf(keys);
  }

  /**
   * JS-SEC-156 (CWE-862): validates, before the base processor decides whether
   * to generate the wrapper at all, that no restriction annotation sits on a
   * method the wrapper leaves alone. The base validation runs in any case, so
   * its own diagnostics are not lost.
   */
  @Override
  protected boolean validateTargetType(TypeElement typeElement) {
    boolean enforceable = verifyRestrictedMethodsAreWrapped(typeElement);
    return super.validateTargetType(typeElement) && enforceable;
  }

  /**
   * Emits a {@code processing/multiple-security-annotations} compile error when
   * {@code element} carries more than one restriction annotation. The
   * runtime scanner enforces "at most one annotation per element"; silently
   * picking the first match here would drop the other constraint without a
   * trace (R031), so the processor fails the compilation instead.
   *
   * <p>JS-SEC-156: the check counts every restriction annotation - the five
   * native ones, {@code @ProtectedBy} and consumer-defined ones - and only the
   * annotations directly present on the element. An annotation inherited from a
   * superclass is overridden by the subclass's own, exactly as the run-time
   * scanner resolves it, and is not a second annotation.
   */
  private void verifyAtMostOneSecurityAnnotation(Element element) {
    List<Binding> restrictions = restrictionsOn(element);
    List<String> present = restrictions.stream()
        .map(Binding::display)
        .toList();
    Optional<Binding> repeated = restrictions.stream()
        .filter(binding -> binding.repeatedIn() != null)
        .findFirst();
    if (present.size() == 1 && repeated.isPresent()) {
      // SB14: a container written by hand with a single element - the run-time scanner
      // refuses every container of a restriction, so the processor does as well.
      messager.printMessage(Diagnostic.Kind.ERROR,
          "processing/multiple-security-annotations: " + element.getSimpleName()
              + " carries " + present.getFirst() + "; a container of a restriction "
              + "annotation is refused like a repeated one (matches the runtime "
              + "one-annotation-per-element scanner contract). Write the restriction once, "
              + "and put several values in one array attribute.",
          element);
    } else if (present.size() > 1) {
      messager.printMessage(Diagnostic.Kind.ERROR,
          "processing/multiple-security-annotations: " + element.getSimpleName()
              + " carries " + present.size() + " security annotations ("
              + String.join(", ", present)
              + "); at most one is allowed per element (matches the runtime "
              + "one-annotation-per-element scanner contract). Keep one, or split "
              + "the logic across separate methods"
              + (repeated.isPresent()
              ? "; a @Repeatable restriction takes several values in one array attribute"
              : "") + ".",
          element);
    }
  }

  /**
   * Emits a {@code processing/empty-security-annotation} compile error when a
   * security annotation on {@code element} carries an empty value array, a
   * blank entry, or a blank policy name (BL02, V00.81 / CWE-863). Before this
   * check the processor lowered e.g. {@code @RequiresPermission({})} into
   * {@code JCustosEnforcer.requireAllPermissions()} — a call that only
   * fails at request time with an {@code IllegalArgumentException}. The
   * runtime annotation scanner already denies empty constraints
   * (JS-SEC-010/011); the processor path now surfaces the misconfiguration
   * where it belongs: at compile time.
   */
  private void verifyNoEmptySecurityAnnotation(Element element) {
    RequiresPermission rp = element.getAnnotation(RequiresPermission.class);
    if (rp != null) {
      verifyValues(element, "@RequiresPermission", rp.value());
    }
    RequiresAllPermissions rap = element.getAnnotation(RequiresAllPermissions.class);
    if (rap != null) {
      verifyValues(element, "@RequiresAllPermissions", rap.value());
    }
    RequiresAnyPermission ranyp = element.getAnnotation(RequiresAnyPermission.class);
    if (ranyp != null) {
      verifyValues(element, "@RequiresAnyPermission", ranyp.value());
    }
    RequiresRole rr = element.getAnnotation(RequiresRole.class);
    if (rr != null) {
      verifyValues(element, "@RequiresRole", rr.value());
    }
    RequiresPolicy rpol = element.getAnnotation(RequiresPolicy.class);
    if (rpol != null && rpol.value().isBlank()) {
      emptyAnnotationError(element, "@RequiresPolicy", "a blank policy name");
    }
  }

  private void verifyValues(Element element, String annotationName, String[] values) {
    if (values.length == 0) {
      emptyAnnotationError(element, annotationName, "an empty value array");
      return;
    }
    for (String value : values) {
      if (value == null || value.isBlank()) {
        emptyAnnotationError(element, annotationName, "a blank entry");
        return;
      }
    }
  }

  private void emptyAnnotationError(Element element, String annotationName, String what) {
    messager.printMessage(Diagnostic.Kind.ERROR,
        "processing/empty-security-annotation: " + annotationName + " on "
            + element.getSimpleName() + " carries " + what
            + " — the generated guard would reject every call only at request "
            + "time. Name the required permission/role/policy, or remove the "
            + "annotation if the member is intentionally unguarded.",
        element);
  }

  /**
   * Appends the guard of one overridden method (JS-SEC-156, CWE-862): the
   * generic {@code JCustosEnforcer.enforce(Method, Class)} call, the very call
   * {@code SecuredProxy} makes. The run-time scanner behind it decides - the
   * method's own restriction first, then the class -, and the last case, no
   * restriction at all, is what makes deny-by-default (JS-SEC-081) apply to
   * generated wrappers.
   *
   * <p>SB13 (CWE-778): until 00.84.30 a single {@code @RequiresRole},
   * {@code @RequiresPermission}, {@code @RequiresAllPermissions} or
   * {@code @RequiresAnyPermission} on the method, or on the {@code @Secured}
   * class itself, was lowered into {@code JCustosEnforcer.requireRole(..)} and
   * its siblings. Those explicit checks audit a denial only, under the route
   * {@code requireRole:ADMIN}, which names neither the class nor the method,
   * while {@code SecuredProxy} audits {@code AccessGranted} and
   * {@code AccessDenied} under {@code <class>#<method>}. Through
   * {@code enforce} the wrapper decides and audits every call as the proxy
   * does.
   *
   * @return {@code true} when a restriction known at compile time guards the
   * method; this feeds the wrapper index, which lists guarded methods only
   */
  private boolean emitGuard(CodeBlock.Builder body,
                            ExecutableElement method,
                            TypeElement securedType) {
    // Only evaluator bindings are restrictions - for the run-time scanner as well
    // (00.84.00). A @JCustosAnnotation binding to anything else, such as core's
    // @PropagateToken, is ignored on both paths and needs no special case here.
    boolean restricted;
    if (!restrictionsOn(method).isEmpty()) {
      restricted = true;
    } else {
      // The scanner's order: the class that declares the method - unless the method
      // opts out with @PublicRoute - then the @Secured class, then a declaration the
      // method overrides or implements (JS-SEC-114). The generic call below enforces
      // all of it at run time; the flag only decides whether the wrapper index lists
      // the method as guarded (JS-SEC-159).
      TypeElement declaringType = (TypeElement) method.getEnclosingElement();
      boolean publicRoute = hasAnnotation(method, PublicRoute.class.getCanonicalName());
      restricted =
          (!publicRoute && typeCarriesRestriction(declaringType))
              || typeCarriesRestriction(securedType)
              || (!publicRoute && overridesRestrictedDeclaration(method, securedType));
    }
    emitGenericEnforce(body, method, securedType);
    return restricted;
  }

  /**
   * JS-SEC-156 (CWE-862): emits {@code JCustosEnforcer.enforce(Method, Class)}
   * for {@code method}. The {@link Method} is resolved once, in a static field
   * of the wrapper, against the {@code @Secured} class - the same element the
   * run-time path inspects - with the erased parameter types of the method.
   */
  private void emitGenericEnforce(CodeBlock.Builder body,
                                  ExecutableElement method,
                                  TypeElement securedType) {
    ClassName sourceClass = ClassName.get(securedType);
    if (guardMethodCount == 0) {
      typeSpecBuilderForTargetClass.addMethod(guardMethodResolver(securedType, sourceClass));
    }
    String field = GUARD_FIELD_PREFIX + guardMethodCount++;

    CodeBlock.Builder initializer = CodeBlock.builder()
        .add("$L($S", GUARD_RESOLVER, method.getSimpleName().toString());
    for (VariableElement parameter : method.getParameters()) {
      initializer.add(", $T.class", TypeName.get(typeUtils.erasure(parameter.asType())));
    }
    initializer.add(")");

    typeSpecBuilderForTargetClass.addField(FieldSpec
        .builder(Method.class, field, Modifier.PRIVATE, Modifier.STATIC, Modifier.FINAL)
        .initializer(initializer.build())
        .build());
    body.addStatement("$T.enforce($L, $T.class)", ENFORCER, field, sourceClass);
  }

  /**
   * The static helper the guard-method fields are initialised with. A method
   * that cannot be resolved - the wrapper is stale against its source class -
   * fails the initialisation of the wrapper class, so no call can slip through
   * unguarded.
   */
  private MethodSpec guardMethodResolver(TypeElement securedType, ClassName sourceClass) {
    String wrapperName = targetClassNameSimpleForGeneratedClass(securedType);
    return MethodSpec.methodBuilder(GUARD_RESOLVER)
        .addModifiers(Modifier.PRIVATE, Modifier.STATIC)
        .returns(Method.class)
        .addParameter(String.class, "name")
        .addParameter(ArrayTypeName.of(ParameterizedTypeName.get(
            ClassName.get(Class.class), WildcardTypeName.subtypeOf(Object.class))),
            "parameterTypes")
        .varargs()
        .addJavadoc("Resolves a guarded method of {@code $L} once, for\n"
            + "{@code JCustosEnforcer.enforce(Method, Class)} (JS-SEC-156).\n",
            securedType.getSimpleName().toString())
        .beginControlFlow("try")
        .addStatement("return $T.class.getMethod(name, parameterTypes)", sourceClass)
        .nextControlFlow("catch ($T e)", NoSuchMethodException.class)
        .addStatement("throw new $T($S + name + $S, e)",
            IllegalStateException.class,
            "jCustos: the generated wrapper " + wrapperName + " cannot resolve "
                + securedType.getQualifiedName() + "#",
            " - its security guard cannot be enforced. Recompile the wrapper "
                + "together with its source class.")
        .endControlFlow()
        .build();
  }

  /**
   * JS-SEC-156 (CWE-862): a restriction annotation on a method the wrapper does
   * not override was dropped without a diagnostic - the run-time path enforces
   * it, the generated wrapper did not even contain the method. Every such
   * method is a compile error now.
   *
   * <p>The walk covers the {@code @Secured} class, its superclasses and its
   * interfaces. A supertype method that a more derived type overrides is
   * skipped: annotations on methods are not inherited, the overriding method is
   * the one that counts.
   *
   * <p>Since 00.84.00 the check asks which restriction the run-time scanner
   * applies, not only which one the method carries: an unannotated method that
   * overrides a restricted declaration, and a public instance method under a
   * class-level restriction of the {@code @Secured} class, are restricted at run
   * time as well - and run for every caller when the wrapper leaves them out.
   * A public instance method left out without any restriction is a warning,
   * because deny-by-default cannot reach it. Every element of the walk is also
   * checked for a restriction composed more than one level deep, and (SB43) for
   * a restriction annotation the run-time scanner cannot see because it is not
   * retained at run time.
   *
   * @return {@code true} when every restricted method is overridden by the wrapper
   */
  private boolean verifyRestrictedMethodsAreWrapped(TypeElement securedType) {
    Set<String> excludedNames = excludedMethodNames(securedType);
    List<ExecutableElement> moreDerived = new ArrayList<>();
    boolean enforceable = true;
    for (TypeElement type : typeClosure(securedType)) {
      enforceable &= verifyNoNestedComposition(type);
      enforceable &= verifyRuntimeRetained(type);
      enforceable &= verifyEvaluatorBound(type);
      for (ExecutableElement method : ElementFilter.methodsIn(type.getEnclosedElements())) {
        enforceable &= verifyNoNestedComposition(method);
        enforceable &= verifyRuntimeRetained(method);
        enforceable &= verifyEvaluatorBound(method);
        boolean overridden = moreDerived.stream()
            .anyMatch(derived -> elementUtils.overrides(derived, method, securedType));
        moreDerived.add(method);
        if (overridden) {
          continue;
        }
        Optional<String> reason = notWrappedBecause(method, excludedNames);
        if (reason.isPresent()) {
          enforceable &= verifyLeftOutMethod(method, type, securedType, reason.get());
        }
      }
    }
    return enforceable;
  }

  /**
   * JS-SEC-156 / XR06 for one method the wrapper does not override, for the reason
   * {@code reason}: a restriction on the method itself, or one the run-time scanner applies
   * to it, is a compile error; a public instance method without one a deny-by-default
   * warning. Shared by the check before generation and (SC021) the check of members that
   * appear after the wrapper has been written.
   *
   * @return {@code false} when a restriction applies that the wrapper cannot enforce
   */
  private boolean verifyLeftOutMethod(ExecutableElement method,
                                      TypeElement type,
                                      TypeElement securedType,
                                      String reason) {
    List<Binding> restrictions = restrictionsOn(method);
    if (!restrictions.isEmpty()) {
      messager.printMessage(Diagnostic.Kind.ERROR,
          DIAG_UNENFORCEABLE + ": " + restrictions.getFirst().display() + " on "
              + type.getSimpleName() + "#" + method.getSimpleName()
              + " cannot be enforced by the generated wrapper of "
              + securedType.getSimpleName() + " — the method " + reason
              + ", and the wrapper overrides public, non-final, non-static "
              + "methods only, so the annotation would have no effect. Make the "
              + "method public and overridable, or remove the annotation and "
              + "guard the call explicitly through JCustosEnforcer.",
          method);
      return false;
    }
    return verifyAppliedRestrictionIsWrapped(method, type, securedType, reason);
  }

  /**
   * XR06 (00.84.00, CWE-862): {@code method} carries no restriction of its own and
   * the wrapper does not override it. Reports the restriction the run-time scanner
   * would apply to it anyway - in the scanner's order: {@link PublicRoute @PublicRoute}
   * on the method opts out, then the class-level restriction of the {@code @Secured}
   * class, then a restricted declaration the method overrides - as an error; a
   * public instance method without any as a deny-by-default warning.
   *
   * <p>Static and private methods are neither reached through the wrapper nor
   * override anything, and the wrapper never overrides an {@link Object} method;
   * they are left alone. A protected or package-private method is not part of the
   * class's public surface, so a class-level restriction is not reported for it -
   * but overriding a restricted declaration is.
   *
   * @return {@code false} when a restriction applies that the wrapper cannot enforce
   */
  private boolean verifyAppliedRestrictionIsWrapped(ExecutableElement method,
                                                    TypeElement type,
                                                    TypeElement securedType,
                                                    String reason) {
    Set<Modifier> modifiers = method.getModifiers();
    if (modifiers.contains(Modifier.STATIC) || modifiers.contains(Modifier.PRIVATE)
        || isObjectMethod(method)
        || hasAnnotation(method, PublicRoute.class.getCanonicalName())) {
      return true;
    }
    boolean publicMethod = modifiers.contains(Modifier.PUBLIC);
    String where = type.getSimpleName() + "#" + method.getSimpleName();
    Optional<String> applied = Optional.empty();
    if (publicMethod) {
      applied = classLevelRestriction(securedType).map(origin ->
          "the class-level restriction " + origin + " applies to " + where);
    }
    if (applied.isEmpty()) {
      applied = overriddenRestrictedDeclaration(method, securedType).map(declaration ->
          where + " overrides or implements "
              + declaration.getEnclosingElement().getSimpleName() + "#"
              + declaration.getSimpleName() + ", whose "
              + restrictionsOn(declaration).getFirst().display() + " applies to it");
    }
    if (applied.isPresent()) {
      messager.printMessage(Diagnostic.Kind.ERROR,
          DIAG_UNENFORCEABLE + ": " + applied.get() + " at run time - SecuredProxy and "
              + "JCustosEnforcer.enforce deny unauthorised calls - but the method "
              + reason + ", so the generated wrapper of " + securedType.getSimpleName()
              + " does not override it and runs it for every caller. Make the method "
              + "public and overridable, put @PublicRoute on it if it is meant to be "
              + "open, or guard the call explicitly through JCustosEnforcer.",
          method);
      return false;
    }
    if (publicMethod && securedType.getAnnotation(PublicRoute.class) == null) {
      messager.printMessage(Diagnostic.Kind.WARNING,
          DIAG_NO_DENY_BY_DEFAULT + ": " + where + " is not overridden by the generated "
              + "wrapper of " + securedType.getSimpleName() + " - the method " + reason
              + " - so deny-by-default does not cover it. Give it a restriction or "
              + "@PublicRoute, or make it public and overridable.",
          method);
    }
    return true;
  }

  /**
   * The class-level restriction the run-time scanner finds for the
   * {@code @Secured} class - the class itself, its superclasses, then its
   * interfaces - rendered for a diagnostic.
   */
  private Optional<String> classLevelRestriction(TypeElement securedType) {
    for (TypeElement candidate : typeClosure(securedType)) {
      List<Binding> restrictions = restrictionsOn(candidate);
      if (!restrictions.isEmpty()) {
        return Optional.of(restrictions.getFirst().display() + " of "
            + candidate.getSimpleName());
      }
    }
    return Optional.empty();
  }

  /**
   * XR08 (00.84.00, CWE-862): the run-time scanner resolves a composed restriction
   * one level deep and throws for anything deeper, because treating the element as
   * unrestricted would open it. The processor reports such an element at compile
   * time: an annotation whose type carries an annotation that composes a
   * restriction in turn ({@code @AdminOnly @interface SuperAdmin}).
   *
   * @return {@code true} when {@code element} carries no such annotation
   */
  private boolean verifyNoNestedComposition(Element element) {
    boolean resolvable = true;
    for (AnnotationMirror mirror : element.getAnnotationMirrors()) {
      if (!(mirror.getAnnotationType().asElement() instanceof TypeElement annotationType)) {
        continue;
      }
      for (AnnotationMirror meta : annotationType.getAnnotationMirrors()) {
        if (meta.getAnnotationType().asElement() instanceof TypeElement metaType
            && !isRestrictionType(metaType)
            && repeatedRestrictionType(metaType).isEmpty()
            && composesRestriction(metaType, new LinkedHashSet<>())) {
          resolvable = false;
          messager.printMessage(Diagnostic.Kind.ERROR,
              DIAG_NESTED_COMPOSITION + ": @" + annotationType.getSimpleName() + " on "
                  + element.getSimpleName() + " carries @" + metaType.getSimpleName()
                  + ", which composes a restriction itself. A composed restriction is "
                  + "resolved one level deep only, and JCustosEnforcer.enforce refuses "
                  + "a deeper one at run time. Put the restriction on @"
                  + annotationType.getSimpleName() + " directly.",
              element);
        }
      }
    }
    return resolvable;
  }

  /**
   * SB43 (CWE-862, CWE-693): the run-time scanner reads restrictions through
   * reflection ({@code getDeclaredAnnotations()}), which returns only annotations
   * with {@code @Retention(RetentionPolicy.RUNTIME)}. A restriction annotation
   * without it - Java's default retention is {@code CLASS} - is present in the
   * annotation mirrors the processor sees, yet {@code JCustosEnforcer.enforce}
   * finds nothing at run time and grants every call under allow-by-omission. The
   * processor is the only component that sees such an annotation, so it fails the
   * compilation. Checked are the annotation written on {@code element}, for a
   * composed one the restriction its type carries, and the container a repeated
   * restriction is held in; each one has to be retained at run time.
   *
   * @return {@code true} when every restriction on {@code element} is visible at run time
   */
  private boolean verifyRuntimeRetained(Element element) {
    Set<TypeElement> reported = new LinkedHashSet<>();
    for (Binding binding : declaredBindings(element)) {
      if (!binding.evaluatorBound()) {
        continue;
      }
      for (TypeElement involved : binding.involvedTypes()) {
        RetentionPolicy retention = retentionOf(involved);
        if (retention == RetentionPolicy.RUNTIME || !reported.add(involved)) {
          continue;
        }
        String via = involved.equals(binding.annotationType())
            ? ""
            : " (through " + binding.display() + ")";
        messager.printMessage(Diagnostic.Kind.ERROR,
            DIAG_NOT_RUNTIME_RETAINED + ": @" + involved.getSimpleName() + " on "
                + element.getSimpleName() + via + " is not @Retention(RUNTIME) but "
                + retention + (involved.getAnnotation(Retention.class) == null
                ? " (the Java default)" : "")
                + "; JCustosEnforcer cannot see it at run time, so the element would "
                + "stay unguarded. Add @Retention(RetentionPolicy.RUNTIME) to @"
                + involved.getSimpleName() + ".",
            element);
      }
    }
    return reported.isEmpty();
  }

  /**
   * SL021 (CWE-1188, CWE-862): a restriction annotation whose {@code @JCustosAnnotation}
   * names a class that is neither an {@link AccessEvaluator} nor an
   * {@link AuthorizationEvaluator}, and that is not declared {@code kind = Kind.ADVICE}. The
   * processor and the run-time scanner used to ignore such a binding like advice, so the
   * element it was written to guard stayed open; the scanner now refuses it at run time, and
   * the processor fails the compilation here. Checked are the annotation written on
   * {@code element} and, for a composed one, the restriction its type carries.
   *
   * @return {@code true} when every restriction on {@code element} names an evaluator
   */
  private boolean verifyEvaluatorBound(Element element) {
    Set<TypeElement> reported = new LinkedHashSet<>();
    for (Binding binding : declaredBindings(element)) {
      TypeElement restriction = binding.composedOf() != null
          ? binding.composedOf()
          : binding.annotationType();
      Optional<TypeMirror> misbound = jCustosAnnotationOf(restriction)
          .flatMap(this::misboundClass);
      if (misbound.isEmpty() || !reported.add(restriction)) {
        continue;
      }
      String via = restriction.equals(binding.annotationType())
          ? ""
          : " (through " + binding.display() + ")";
      messager.printMessage(Diagnostic.Kind.ERROR,
          DIAG_RESTRICTION_WITHOUT_EVALUATOR + ": @" + restriction.getSimpleName() + " on "
              + element.getSimpleName() + via + " is bound to " + misbound.get()
              + ", which is neither an AccessEvaluator nor an AuthorizationEvaluator; the "
              + "element would not be guarded by it. Implement one of them, or mark the "
              + "binding as non-restricting with @JCustosAnnotation(value = ..., kind = "
              + "JCustosAnnotation.Kind.ADVICE).",
          element);
    }
    return reported.isEmpty();
  }

  /**
   * The retention of {@code annotationType}; {@code CLASS} when it declares none.
   * {@code @Retention} is itself retained at run time, so it is readable for source
   * and binary types alike.
   */
  private static RetentionPolicy retentionOf(TypeElement annotationType) {
    Retention retention = annotationType.getAnnotation(Retention.class);
    return retention == null ? RetentionPolicy.CLASS : retention.value();
  }

  /** Whether the run-time scanner can see every annotation type {@code binding} involves. */
  private static boolean runtimeRetained(Binding binding) {
    return binding.involvedTypes().stream()
        .allMatch(type -> retentionOf(type) == RetentionPolicy.RUNTIME);
  }

  /** Whether {@code @JCustosAnnotation} on {@code annotationType} binds an evaluator. */
  private boolean isRestrictionType(TypeElement annotationType) {
    return jCustosAnnotationOf(annotationType).map(this::bindsEvaluator).orElse(false);
  }

  /**
   * Whether an annotation of {@code annotationType} brings a restriction with it at
   * any depth - a container of a restriction (SB14) included. {@code visited} breaks
   * the cycles annotation types may form.
   */
  private boolean composesRestriction(TypeElement annotationType, Set<TypeElement> visited) {
    if (!visited.add(annotationType)) {
      return false;
    }
    for (AnnotationMirror meta : annotationType.getAnnotationMirrors()) {
      if (meta.getAnnotationType().asElement() instanceof TypeElement metaType
          && (isRestrictionType(metaType) || composesRestriction(metaType, visited)
          || containedRepeatable(metaType)
          .filter(contained -> isRestrictionType(contained)
              || composesRestriction(contained, visited))
          .isPresent())) {
        return true;
      }
    }
    return false;
  }

  /**
   * SB14 (CWE-862): the restriction type {@code annotationType} is the container of, if
   * it is one - the run-time scanner's criteria: {@code value()} returns {@code T[]}, and
   * {@code T} is {@link Repeatable @Repeatable} with {@code annotationType} as its
   * container, and {@code T} is a restriction or composes one.
   */
  private Optional<TypeElement> repeatedRestrictionType(TypeElement annotationType) {
    return containedRepeatable(annotationType)
        .filter(contained -> isRestrictionType(contained)
            || composesRestriction(contained, new LinkedHashSet<>()));
  }

  /** The repeatable annotation type {@code annotationType} is the container of, if any. */
  private Optional<TypeElement> containedRepeatable(TypeElement annotationType) {
    for (ExecutableElement member : ElementFilter.methodsIn(annotationType.getEnclosedElements())) {
      if (!member.getSimpleName().contentEquals("value")
          || !(member.getReturnType() instanceof ArrayType array)
          || !(array.getComponentType() instanceof DeclaredType component)
          || !(component.asElement() instanceof TypeElement contained)
          || contained.getKind() != ElementKind.ANNOTATION_TYPE) {
        continue;
      }
      for (AnnotationMirror meta : contained.getAnnotationMirrors()) {
        if (meta.getAnnotationType().asElement() instanceof TypeElement metaType
            && metaType.getQualifiedName().contentEquals(Repeatable.class.getCanonicalName())
            && annotationValue(meta, "value") instanceof TypeMirror container
            && typeUtils.isSameType(typeUtils.erasure(container),
            typeUtils.erasure(annotationType.asType()))) {
          return Optional.of(contained);
        }
      }
    }
    return Optional.empty();
  }

  /** The explicitly written value of the member {@code name} of {@code mirror}, or {@code null}. */
  private static Object annotationValue(AnnotationMirror mirror, String name) {
    for (Map.Entry<? extends ExecutableElement, ? extends AnnotationValue> entry
        : mirror.getElementValues().entrySet()) {
      if (entry.getKey().getSimpleName().contentEquals(name)) {
        return entry.getValue().getValue();
      }
    }
    return null;
  }

  /** The annotations held by the container {@code mirror} in its {@code value()}. */
  private static List<AnnotationMirror> containedMirrors(AnnotationMirror mirror) {
    List<AnnotationMirror> contained = new ArrayList<>();
    if (annotationValue(mirror, "value") instanceof List<?> values) {
      for (Object value : values) {
        if (value instanceof AnnotationValue element
            && element.getValue() instanceof AnnotationMirror annotation) {
          contained.add(annotation);
        }
      }
    }
    return contained;
  }

  /**
   * Why the wrapper does not override {@code method} by design; empty when it should. Mirrors
   * the modifier, {@code Object}-method, {@code @SkipProxy} and {@code excludeMethodNames}
   * steps of the method filter of the proxybuilder base processor - not its duplicate
   * detection, which compares printed parameter types and can drop an overload whose type
   * variables differ only in their bounds. An empty result therefore does not prove that the
   * wrapper overrides the method; {@link #coversBeforeWrite} and the SC021 rounds compare the
   * methods actually generated (SL125).
   */
  private Optional<String> notWrappedBecause(ExecutableElement method,
                                             Set<String> excludedNames) {
    Set<Modifier> modifiers = method.getModifiers();
    if (modifiers.contains(Modifier.PRIVATE)) {
      return Optional.of("is private");
    }
    if (modifiers.contains(Modifier.STATIC)) {
      return Optional.of("is static");
    }
    if (modifiers.contains(Modifier.FINAL)) {
      return Optional.of("is final");
    }
    if (!modifiers.contains(Modifier.PUBLIC)) {
      return Optional.of(modifiers.contains(Modifier.PROTECTED)
          ? "is protected" : "is package-private");
    }
    if (isObjectMethod(method)) {
      return Optional.of("is an Object method (equals, hashCode, toString, finalize), "
          + "which the wrapper never overrides");
    }
    if (method.getAnnotation(SkipProxy.class) != null) {
      return Optional.of("is excluded from the wrapper by @SkipProxy");
    }
    if (excludedNames.contains(method.getSimpleName().toString())) {
      return Optional.of("is excluded from the wrapper by "
          + "@ProxyBuilderOptions(excludeMethodNames)");
    }
    return Optional.empty();
  }

  private static Set<String> excludedMethodNames(TypeElement securedType) {
    ProxyBuilderOptions options = securedType.getAnnotation(ProxyBuilderOptions.class);
    return options == null ? Set.of() : Set.of(options.excludeMethodNames());
  }

  // ── restriction model (JS-SEC-156) ───────────────────────────────

  /**
   * A restriction an element carries, found the way the run-time scanner finds
   * it: an annotation directly present on the element whose annotation type is
   * meta-annotated with {@link JCustosAnnotation}, or - one level deep - such an
   * annotation on the annotation type of an annotation the element carries (a
   * composed annotation, JS-SEC-154).
   *
   * @param annotationType the annotation type written on the element
   * @param evaluatorBound whether {@code @JCustosAnnotation} binds it to an
   *                       {@link AccessEvaluator} or {@link AuthorizationEvaluator},
   *                       which is what makes it a restriction the enforcer can
   *                       evaluate
   * @param composedOf     for a composed annotation the restriction annotation on
   *                       its type, otherwise {@code null}; a composed restriction
   *                       is never lowered natively
   * @param repeatedIn     the container annotation type the binding was found in - a
   *                       {@code @Repeatable} annotation written more than once, or a
   *                       container written by hand (SB14) - otherwise {@code null}
   */
  private record Binding(TypeElement annotationType, boolean evaluatorBound, TypeElement composedOf,
                         TypeElement repeatedIn) {

    String display() {
      String shown = composedOf == null
          ? "@" + annotationType.getSimpleName()
          : "@" + annotationType.getSimpleName() + " (composed of @" + composedOf.getSimpleName() + ")";
      return repeatedIn == null ? shown : shown + " [in container @" + repeatedIn.getSimpleName() + "]";
    }

    /**
     * SB43: the annotation types the run-time scanner has to see through reflection
     * to find this restriction - the annotation, the restriction it is composed of,
     * and the container it is held in.
     */
    List<TypeElement> involvedTypes() {
      return Stream.of(annotationType, composedOf, repeatedIn)
          .filter(Objects::nonNull)
          .toList();
    }
  }

  private List<Binding> declaredBindings(Element element) {
    List<Binding> bindings = new ArrayList<>();
    for (AnnotationMirror mirror : element.getAnnotationMirrors()) {
      if (!(mirror.getAnnotationType().asElement() instanceof TypeElement annotationType)) {
        continue;
      }
      // SB14 (CWE-862): a @Repeatable restriction written twice reaches the processor as one
      // container annotation, which is no restriction itself. Every annotation it holds
      // counts as written on the element, so two of them are two restrictions.
      Optional<TypeElement> repeated = repeatedRestrictionType(annotationType);
      if (repeated.isPresent()) {
        List<AnnotationMirror> held = containedMirrors(mirror);
        for (AnnotationMirror contained : held) {
          if (contained.getAnnotationType().asElement() instanceof TypeElement containedType) {
            addBindings(containedType, annotationType, bindings);
          }
        }
        if (held.isEmpty()) {
          // An empty container is refused at run time as well; count it so it is reported.
          bindings.add(new Binding(repeated.get(), true, null, annotationType));
        }
        continue;
      }
      addBindings(annotationType, null, bindings);
    }
    return bindings;
  }

  /**
   * The bindings an annotation of {@code annotationType} written on an element brings:
   * its own restriction, and those of a composed annotation one level deep.
   *
   * @param repeatedIn the container the annotation was found in, or {@code null}
   */
  private void addBindings(TypeElement annotationType, TypeElement repeatedIn, List<Binding> bindings) {
    jCustosAnnotationOf(annotationType).ifPresent(binding ->
        bindings.add(new Binding(annotationType, bindsEvaluator(binding), null, repeatedIn)));
    // JS-SEC-154 (CWE-862): the run-time scanner resolves a composed annotation such as
    // `@Retention(RUNTIME) @RequiresRole("ADMIN") @interface AdminOnly` one level deep. The
    // processor did not: on a class with a native class-level restriction it lowered the class
    // restriction for such a method, and the wrapper granted what SecuredProxy denied.
    // Mirrors include annotations of every retention; SB43 rejects those reflection cannot see.
    for (AnnotationMirror meta : annotationType.getAnnotationMirrors()) {
      if (!(meta.getAnnotationType().asElement() instanceof TypeElement metaType)) {
        continue;
      }
      Optional<TypeElement> repeatedMeta = repeatedRestrictionType(metaType);
      if (repeatedMeta.isPresent()) {
        // SB14: the composed type carries the restriction repeatedly, as a container.
        List<AnnotationMirror> held = containedMirrors(meta);
        if (held.isEmpty()) {
          bindings.add(new Binding(annotationType, true, repeatedMeta.get(), metaType));
        }
        for (AnnotationMirror contained : held) {
          if (contained.getAnnotationType().asElement() instanceof TypeElement containedType) {
            // A contained annotation that composes a restriction itself counts as one: the
            // run-time scanner refuses the container either way.
            boolean evaluatorBound = jCustosAnnotationOf(containedType)
                .map(this::bindsEvaluator)
                .orElse(true);
            bindings.add(new Binding(annotationType, evaluatorBound, containedType, metaType));
          }
        }
        continue;
      }
      jCustosAnnotationOf(metaType).ifPresent(binding -> bindings.add(
          new Binding(annotationType, bindsEvaluator(binding), metaType, repeatedIn)));
    }
  }

  /** The {@code @JCustosAnnotation} on {@code annotationType}, if it carries one. */
  private static Optional<AnnotationMirror> jCustosAnnotationOf(TypeElement annotationType) {
    for (AnnotationMirror meta : annotationType.getAnnotationMirrors()) {
      if (meta.getAnnotationType().asElement() instanceof TypeElement metaType
          && metaType.getQualifiedName()
          .contentEquals(JCustosAnnotation.class.getCanonicalName())) {
        return Optional.of(meta);
      }
    }
    return Optional.empty();
  }

  /**
   * The restriction annotations directly present on {@code element} that the run-time
   * scanner can see. SB43: a binding that is not retained at run time is no restriction
   * at run time, so it neither selects a guard nor lists the method as guarded in the
   * wrapper index; {@link #verifyRuntimeRetained(Element)} reports it as an error.
   */
  private List<Binding> restrictionsOn(Element element) {
    return declaredBindings(element).stream()
        .filter(Binding::evaluatorBound)
        .filter(SecuredAnnotationProcessor::runtimeRetained)
        .toList();
  }

  /**
   * Whether the binding is a restriction. SL021: a binding declared {@code kind = ADVICE}
   * is none; every other binding is - also one whose class is no evaluator, which
   * {@link #verifyEvaluatorBound(Element)} reports as an error, so the guarded side is kept.
   */
  private boolean bindsEvaluator(AnnotationMirror jCustosAnnotation) {
    return !isAdvice(jCustosAnnotation);
  }

  /** SL021: whether {@code @JCustosAnnotation} declares {@code kind = Kind.ADVICE}. */
  private static boolean isAdvice(AnnotationMirror jCustosAnnotation) {
    for (Map.Entry<? extends ExecutableElement, ? extends AnnotationValue> entry
        : jCustosAnnotation.getElementValues().entrySet()) {
      if (entry.getKey().getSimpleName().contentEquals(ATTRIBUTE_KIND)
          && entry.getValue().getValue() instanceof VariableElement constant) {
        return constant.getSimpleName().contentEquals(KIND_ADVICE);
      }
    }
    return false;
  }

  /**
   * SL021: the bound class of a restriction binding when it is neither an
   * {@link AccessEvaluator} nor an {@link AuthorizationEvaluator}; empty for advice, for an
   * evaluator, and when the class cannot be resolved at this point (the binding then stays a
   * restriction, the guarded side).
   */
  private Optional<TypeMirror> misboundClass(AnnotationMirror jCustosAnnotation) {
    if (isAdvice(jCustosAnnotation)) {
      return Optional.empty();
    }
    for (Map.Entry<? extends ExecutableElement, ? extends AnnotationValue> entry
        : jCustosAnnotation.getElementValues().entrySet()) {
      if (entry.getKey().getSimpleName().contentEquals("value")
          && entry.getValue().getValue() instanceof TypeMirror bound) {
        if (bound.getKind() == TypeKind.ERROR) {
          return Optional.empty();
        }
        TypeMirror erased = typeUtils.erasure(bound);
        boolean evaluator = Stream.of(AccessEvaluator.class, AuthorizationEvaluator.class)
            .map(type -> elementUtils.getTypeElement(type.getCanonicalName()))
            .anyMatch(type -> type != null
                && typeUtils.isAssignable(erased, typeUtils.erasure(type.asType())));
        return evaluator ? Optional.empty() : Optional.of(bound);
      }
    }
    return Optional.empty();
  }

  /**
   * Whether {@code type}, one of its superclasses or one of its interfaces
   * declares a restriction - the class-level walk of the run-time scanner.
   */
  private boolean typeCarriesRestriction(TypeElement type) {
    return typeClosure(type).stream()
        .anyMatch(candidate -> !restrictionsOn(candidate).isEmpty());
  }

  /**
   * JS-SEC-159 (CWE-862): whether {@code method}, as a member of the {@code @Secured}
   * class, overrides or implements a supertype declaration that carries a
   * restriction. Annotations on methods are not inherited in Java; the run-time
   * scanner looks for such a declaration after the class-level restriction, and the
   * generic guard the wrapper emits applies it.
   */
  private boolean overridesRestrictedDeclaration(ExecutableElement method, TypeElement securedType) {
    return overriddenRestrictedDeclaration(method, securedType).isPresent();
  }

  /** The first restricted supertype declaration {@code method} overrides or implements. */
  private Optional<ExecutableElement> overriddenRestrictedDeclaration(ExecutableElement method,
                                                                      TypeElement securedType) {
    Element declaringType = method.getEnclosingElement();
    for (TypeElement type : typeClosure(securedType)) {
      if (type.equals(declaringType)) {
        continue;
      }
      for (ExecutableElement candidate : ElementFilter.methodsIn(type.getEnclosedElements())) {
        if (!restrictionsOn(candidate).isEmpty()
            && elementUtils.overrides(method, candidate, securedType)) {
          return Optional.of(candidate);
        }
      }
    }
    return Optional.empty();
  }

  /** {@code type}, then its superclasses, then every interface; without {@link Object}. */
  private Set<TypeElement> typeClosure(TypeElement type) {
    Set<TypeElement> closure = new LinkedHashSet<>();
    collectTypeClosure(type, closure);
    return closure;
  }

  private void collectTypeClosure(TypeElement type, Set<TypeElement> closure) {
    if (type == null
        || type.getQualifiedName().contentEquals(Object.class.getCanonicalName())
        || !closure.add(type)) {
      return;
    }
    if (typeUtils.asElement(type.getSuperclass()) instanceof TypeElement superclass) {
      collectTypeClosure(superclass, closure);
    }
    for (TypeMirror implemented : type.getInterfaces()) {
      if (typeUtils.asElement(implemented) instanceof TypeElement implementedType) {
        collectTypeClosure(implementedType, closure);
      }
    }
  }

  /**
   * Writes the merged wrapper index in {@code processingOver()}. Reads
   * the pre-existing file once, merges the entries collected in this
   * compilation (replacing prior entries for the same source FQN), and
   * writes a deterministic, alphabetically sorted file. Failures are
   * {@link Diagnostic.Kind#WARNING} — wrapper generation success is
   * never affected by index-write problems.
   *
   * <p>SB44: a row names the wrapper actually written ({@code @ProxyName} and
   * suffix included), and a source class whose wrapper could not be written in
   * this compilation has no row - its row from an earlier build is dropped.
   *
   * <p>Implementation notes (matching Konzept §11.3):
   * <ul>
   *   <li>{@link javax.annotation.processing.Filer#getResource} may throw
   *       {@link IOException} or {@link UnsupportedOperationException}
   *       in some in-memory file managers; both are treated as
   *       "no prior file present".</li>
   *   <li>{@link javax.annotation.processing.Filer#createResource} may
   *       throw {@link FilerException} on re-write; the writer runs in
   *       {@code processingOver()} so it is invoked exactly once per
   *       compilation.</li>
   * </ul>
   */
  private void writeIndex() {
    Map<String, IndexEntry> merged = readExistingIndex();
    // SB44: a source whose wrapper could not be written loses the row of an earlier build.
    unwrittenSources.forEach(merged::remove);
    merged.putAll(indexBySource);

    if (merged.isEmpty() && unwrittenSources.isEmpty()) {
      return;
    }

    try {
      FileObject out = filer.createResource(
          StandardLocation.CLASS_OUTPUT, "", INDEX_RESOURCE_PATH);
      try (Writer w = out.openWriter()) {
        w.write(INDEX_MARKER_COMMENT);
        w.write("\n");
        for (Map.Entry<String, IndexEntry> e : merged.entrySet()) {
          String sourceFqn = e.getKey();
          // SB44: the name the wrapper was written with, @ProxyName and suffix included.
          String generatedFqn = e.getValue().generatedFqn();
          // de-dup methods while preserving insertion order
          String methods = new LinkedHashSet<>(e.getValue().methods()).stream()
              .collect(Collectors.joining(INDEX_METHOD_SEPARATOR));
          w.write(sourceFqn);
          w.write(INDEX_FIELD_SEPARATOR);
          w.write(generatedFqn);
          w.write(INDEX_FIELD_SEPARATOR);
          w.write(INDEX_PROCESSOR_ID);
          w.write(INDEX_FIELD_SEPARATOR);
          w.write(INDEX_PROXYBUILDER_VERSION);
          w.write(INDEX_FIELD_SEPARATOR);
          w.write(methods);
          // V00.74 sixth field — wrapper kind.
          w.write(INDEX_FIELD_SEPARATOR);
          w.write(INDEX_KIND_SECURED);
          w.write("\n");
        }
      }
    } catch (FilerException fe) {
      messager.printMessage(Diagnostic.Kind.WARNING,
          "processor/index-write-failed: " + fe.getMessage());
    } catch (IOException io) {
      messager.printMessage(Diagnostic.Kind.WARNING,
          "processor/index-write-failed: " + io.getMessage());
    }
  }

  /**
   * The version of the proxybuilder base processor on the processor path, from the
   * Maven metadata of its jar; {@link #UNKNOWN_PROXYBUILDER_VERSION} if that cannot
   * be read or would not fit into an index field.
   */
  static String proxyBuilderVersion() {
    ClassLoader loader = BasicStaticProxyAnnotationProcessor.class.getClassLoader();
    try (InputStream in = loader == null
        ? ClassLoader.getSystemResourceAsStream(PROXYBUILDER_POM_PROPERTIES)
        : loader.getResourceAsStream(PROXYBUILDER_POM_PROPERTIES)) {
      if (in == null) {
        return UNKNOWN_PROXYBUILDER_VERSION;
      }
      Properties properties = new Properties();
      properties.load(in);
      String version = properties.getProperty(PROXYBUILDER_VERSION_KEY, "").strip();
      boolean fitsTheIndex = !version.isEmpty()
          && version.chars().noneMatch(c -> c == ':' || c == ',' || Character.isWhitespace(c));
      return fitsTheIndex ? version : UNKNOWN_PROXYBUILDER_VERSION;
    } catch (IOException | RuntimeException unreadable) {
      return UNKNOWN_PROXYBUILDER_VERSION;
    }
  }

  private Map<String, IndexEntry> readExistingIndex() {
    Map<String, IndexEntry> result = new TreeMap<>();
    try {
      FileObject existing = filer.getResource(
          StandardLocation.CLASS_OUTPUT, "", INDEX_RESOURCE_PATH);
      try (BufferedReader r = new BufferedReader(existing.openReader(true))) {
        String line;
        while ((line = r.readLine()) != null) {
          if (line.isBlank() || line.startsWith("#")) {
            continue;
          }
          String[] parts = line.split(INDEX_FIELD_SEPARATOR, 6);
          if (parts.length < 5) {
            continue;
          }
          List<String> methods = parts[4].isBlank()
              ? new ArrayList<>()
              : new ArrayList<>(Arrays.asList(parts[4].split(INDEX_METHOD_SEPARATOR)));
          methods.replaceAll(String::trim);
          result.put(parts[0].trim(), new IndexEntry(parts[1].trim(), methods));
        }
      }
    } catch (IOException | RuntimeException ignored) {
      // No prior file (or unreadable resource in in-memory file manager)
      // → start with an empty map. RuntimeException covers
      // UnsupportedOperationException from some Filer implementations.
    }
    return result;
  }

  /** One row of the wrapper index: the wrapper written for a source class and its guarded methods. */
  private record IndexEntry(String generatedFqn, List<String> methods) {
  }

  /**
   * SC021: a wrapper written in this compilation.
   *
   * @param wrapperFqn        the name the wrapper was written with
   * @param wrappedSignatures the {@linkplain #signatureKey signature keys} of the methods it overrides
   * @param membersAtWrite    the {@linkplain #memberKey member keys} of the type closure of the
   *                          source class when the wrapper was written
   */
  private record WrittenWrapper(String wrapperFqn, Set<String> wrappedSignatures,
                                Set<String> membersAtWrite) {
  }
}
