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
package eu.jsentinel.jcustos.propagation.proxy;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.annotations.PropagateToken;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.credential.propagation.HeaderValue;
import eu.jsentinel.jcustos.credential.propagation.OutboundCall;
import eu.jsentinel.jcustos.credential.propagation.OutboundHeaderContext;
import eu.jsentinel.jcustos.credential.propagation.PropagateTokenAdvisor;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Runtime / JDK Dynamic Proxy path for {@code @PropagateToken}.
 *
 * <p>{@code PropagatingProxy.wrap(Interface.class, impl)} returns a
 * proxy that, on every annotated method call, opens an
 * {@link OutboundHeaderContext#open(java.util.Optional) OutboundHeaderContext scope}
 * with the advisor-resolved {@link HeaderValue} for the duration of the
 * delegate call. A header applies to exactly the call it was resolved for:
 * when the strategy resolves none, the delegate sees no header even inside
 * another annotated call on the same thread, and the enclosing call's header
 * is back in place once the delegate returns or throws (SB56, since
 * 00.84.30; before, the inner call inherited the outer header). Useful
 * for tests, lambdas, and consumers that already work with interfaces;
 * production code on concrete classes uses the compile-time
 * {@code <Type>Propagating} wrapper (V00.74 Prompt 013) - not for a
 * {@code @Secured} class, for which the processor refuses that wrapper with
 * {@code propagation/secured-target} (SC069, since 00.87.00).
 *
 * <p><strong>With {@code @Secured} (SC069).</strong> For a guarded class put
 * {@code @PropagateToken} on an interface and wrap the guarded instance:
 * {@code PropagatingProxy.wrap(Iface.class, new XSecured())}. This proxy resolves
 * the header - and so runs the strategy, a token exchange for instance - before the
 * delegate's guard is consulted; a refused caller still causes one strategy call,
 * with its own (or no) credential.
 *
 * <p><strong>Default methods</strong> (SC012, since 00.87.00). A default method of the
 * interface that the delegate does not override runs on the proxy
 * ({@link InvocationHandler#invokeDefault(Object, Method, Object...)}), not on the delegate:
 * inside its body {@code this} is the proxy, so every call it makes to another method of the
 * interface goes through the proxy again and receives its own annotation, its own strategy and
 * its own scope. The default method itself is resolved like any other method (method-level
 * annotation, otherwise the interface-level one); that header applies to the HTTP calls its body
 * makes directly. Up to 00.86.00 the body ran on the delegate, so a call through {@code this}
 * bypassed the proxy and sent the default method's header to a service its own strategy
 * refuses. A default method the delegate overrides runs on the delegate, as every other method.
 *
 * <p>One form of default method cannot run on the proxy: the delegate implements a
 * sub-interface of the contract that overrides the default method with a default method of its
 * own. The proxy only implements the contract, so it cannot run that body; it runs on the
 * delegate inside an <em>empty</em> scope - it and every call it makes through {@code this} see
 * no header, neither its own nor that of an enclosing call - and the proxy logs
 * {@value #DEFAULT_METHOD_NOT_INTERCEPTED} once per interface and method. Wrap the delegate with
 * the sub-interface, or override the method in the implementation class. The interface itself
 * has to be accessible to the proxy (public, or package-private in this package), as for every
 * other method: otherwise each call fails before a body runs, with an
 * {@link java.lang.reflect.UndeclaredThrowableException} caused by {@link IllegalAccessException}.
 *
 * <p>The same holds when the delegate is itself a JDK dynamic proxy - a {@code SecuredProxy}, a
 * second {@code PropagatingProxy}, a metrics or logging proxy (SC012-D3, since 00.87.00). Such a
 * delegate runs a default method with its own proxy as {@code this}, so the calls of the body
 * would bypass this proxy; and running the body here instead would skip whatever the inner proxy
 * does for the default method itself, a security check included. A default method therefore
 * reaches such a delegate inside an <em>empty</em> scope, and the proxy logs
 * {@value #DEFAULT_METHOD_NOT_INTERCEPTED} once per interface and method; its other methods are
 * propagated as usual. Put this proxy directly around the implementation where default methods
 * need headers. A hand-written decorator or a class-based proxy that overrides the default method
 * and forwards it to another proxy cannot be told apart from an ordinary override: its forwarded
 * call runs outside this proxy, so the inner calls keep the default method's header. Do not
 * place such a forwarding layer between this proxy and the implementation.
 *
 * <p>Calls a delegate class makes to its own methods through {@code this} - without a default
 * method in between - never reach a JDK dynamic proxy and keep the header of the call that is
 * running. For concrete classes use the generated {@code <Type>Propagating} wrapper, or call the
 * other method through the proxy.
 *
 * <p><strong>Methods without {@code @PropagateToken}</strong> (SC078, CWE-441, since 00.87.00) -
 * neither on the method nor on the contract - run in an <em>empty</em> scope: they see no header,
 * also when another gateway calls them from inside its annotated call on the same thread. A
 * method left unannotated on purpose (a public lookup) therefore sends nothing, as an annotated
 * method whose strategy refuses the audience does. Up to 00.86.00 such a method ran without a
 * scope and its HTTP client sent the enclosing call's token to its own service.
 *
 * <p>{@code Object.toString()}, {@code equals()}, {@code hashCode()}
 * on the proxy short-circuit to delegate-only — they are never
 * annotated and reach no HTTP client.
 *
 * @since 00.74.00
 */
public final class PropagatingProxy {

  /**
   * Log code: a default method cannot run on the proxy - the delegate overrides it in a
   * sub-interface of the contract (SC012-D1), or the delegate is itself a JDK dynamic proxy
   * (SC012-D3) - so it runs on the delegate without a header (SC012).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String DEFAULT_METHOD_NOT_INTERCEPTED =
      "propagation/default-method-not-intercepted";

  /** Upper bound on remembered default methods; they come from code, the bound is a back-stop. */
  private static final int MAX_REPORTED_METHODS = 1024;

  private static final Set<String> REPORTED_METHODS = ConcurrentHashMap.newKeySet();

  private PropagatingProxy() {
    throw new AssertionError("no instances");
  }

  /**
   * Wrap {@code delegate} behind a JDK Dynamic Proxy that runs the
   * {@link PropagateTokenAdvisor.Default} for every
   * {@code @PropagateToken}-annotated call.
   *
   * @param contract the interface — must be an interface type
   * @param delegate the underlying implementation
   * @param <T>      the contract type
   * @return a propagation-aware proxy
   * @throws IllegalArgumentException if {@code contract} is not an interface
   */
  @SuppressWarnings("unchecked")
  public static <T> T wrap(Class<T> contract, T delegate) {
    Objects.requireNonNull(contract, "contract");
    Objects.requireNonNull(delegate, "delegate");
    if (!contract.isInterface()) {
      throw new IllegalArgumentException(
          "PropagatingProxy.wrap requires an interface; got " + contract.getName());
    }
    return (T) Proxy.newProxyInstance(
        contract.getClassLoader(),
        new Class<?>[]{contract},
        new Handler<>(contract, delegate));
  }

  /**
   * How a method reaches its body: on the delegate, as a default method on the proxy, or - for a
   * default method the proxy cannot run - on the delegate without a header (SC012).
   */
  private enum Dispatch {
    DELEGATE,
    DEFAULT_ON_PROXY,
    /** SC012-D1: the delegate overrides the default in a sub-interface the proxy lacks. */
    DEFAULT_NOT_INTERCEPTED,
    /** SC012-D3: the delegate is a JDK dynamic proxy and would run the body on itself. */
    DEFAULT_ON_PROXY_DELEGATE
  }

  /**
   * Invocation handler — looks up {@code @PropagateToken} per method,
   * runs the advisor and delegates inside an {@link OutboundHeaderContext}
   * scope that carries exactly the resolved header, or none; an unannotated
   * method runs in an empty scope (SC078), only {@code Object} methods go
   * straight through.
   */
  private static final class Handler<T> implements InvocationHandler, HasLogger {

    private final Class<T> contract;
    private final T delegate;
    private final Map<Method, Dispatch> dispatch = new ConcurrentHashMap<>();

    Handler(Class<T> contract, T delegate) {
      this.contract = contract;
      this.delegate = delegate;
    }

    @Override
    public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
      if (method.getDeclaringClass() == Object.class) {
        return invokeDirect(method, args);
      }
      Dispatch route = dispatch.computeIfAbsent(method, this::dispatchOf);
      if (route == Dispatch.DEFAULT_NOT_INTERCEPTED
          || route == Dispatch.DEFAULT_ON_PROXY_DELEGATE) {
        // SC012: fail closed - the body bypasses the proxy for its calls through this, so neither
        // it nor they may see a header, not this method's and not the one of an enclosing call
        reportNotIntercepted(route, method);
        try (OutboundHeaderContext.Scope ignored = OutboundHeaderContext.open(Optional.empty())) {
          return invokeDirect(method, args);
        }
      }
      PropagateToken annotation = findAnnotation(method);
      if (annotation == null) {
        // SC078 (CWE-441): an unannotated gateway method never sees the header of an enclosing
        // annotated call - "not annotated" sends nothing, like "annotated, audience refused"
        try (OutboundHeaderContext.Scope ignored = OutboundHeaderContext.open(Optional.empty())) {
          return invokeBody(route, proxy, method, args);
        }
      }
      TokenCredentialStore store = JCustosServiceResolver.tokenCredentialStore();
      OutboundCall call = new OutboundCall(
          contract.getSimpleName(),
          method.getName(),
          annotation.audience(),
          Map.of());
      Optional<HeaderValue> header = PropagateTokenAdvisor.Default.INSTANCE
          .adviseFor(annotation, call, store);
      // SB56: open a scope even without a header, so the delegate never sees the header of an
      // enclosing annotated call; the scope restores that header when the delegate returns
      try (OutboundHeaderContext.Scope ignored = OutboundHeaderContext.open(header)) {
        return invokeBody(route, proxy, method, args);
      }
    }

    /**
     * Method-level annotation if present, otherwise class-level.
     * Identical resolution rule to {@code @RequiresRole}.
     */
    private PropagateToken findAnnotation(Method method) {
      PropagateToken methodLevel = method.getAnnotation(PropagateToken.class);
      if (methodLevel != null) return methodLevel;
      return contract.getAnnotation(PropagateToken.class);
    }

    /**
     * SC012: a default method the delegate does not override runs on the proxy, so that its
     * calls through {@code this} come back through {@link #invoke}. The answer per method never
     * changes and is cached.
     */
    private Dispatch dispatchOf(Method method) {
      if (!method.isDefault()) {
        return Dispatch.DELEGATE;
      }
      if (Proxy.isProxyClass(delegate.getClass())) {
        // SC012-D3: a JDK proxy class implements every method as final and non-default, and runs
        // a default body with its own proxy as this; running it here instead would skip what the
        // inner proxy does for the default method itself, a security check included
        return Dispatch.DEFAULT_ON_PROXY_DELEGATE;
      }
      Method implementation;
      try {
        implementation = delegate.getClass().getMethod(method.getName(), method.getParameterTypes());
      } catch (NoSuchMethodException e) {
        return Dispatch.DEFAULT_NOT_INTERCEPTED;
      }
      if (!implementation.isDefault()) {
        return Dispatch.DELEGATE;
      }
      // the delegate runs the default of an interface the proxy does not implement (one that
      // extends the contract and overrides the method): the proxy cannot run that body
      return implementation.getDeclaringClass() == method.getDeclaringClass()
          ? Dispatch.DEFAULT_ON_PROXY
          : Dispatch.DEFAULT_NOT_INTERCEPTED;
    }

    private void reportNotIntercepted(Dispatch route, Method method) {
      if (REPORTED_METHODS.size() >= MAX_REPORTED_METHODS) {
        return;
      }
      if (!REPORTED_METHODS.add(contract.getName() + '#' + method + '/' + route)) {
        return;
      }
      if (route == Dispatch.DEFAULT_ON_PROXY_DELEGATE) {
        logger().warn("{}: service={} method={} is a default method and the delegate is itself a "
                + "JDK dynamic proxy, which would run its body outside this proxy, so it runs "
                + "without a propagated header; wrap the implementation directly with "
                + "PropagatingProxy",
            DEFAULT_METHOD_NOT_INTERCEPTED, contract.getName(), method.getName());
      } else {
        logger().warn("{}: service={} method={} is overridden by a default method of an interface "
                + "the proxy does not implement, so its body runs on the delegate without a "
                + "propagated header; wrap the delegate with that interface or override the "
                + "method in the implementation class",
            DEFAULT_METHOD_NOT_INTERCEPTED, contract.getName(), method.getName());
      }
    }

    private Object invokeBody(Dispatch route, Object proxy, Method method, Object[] args)
        throws Throwable {
      if (route == Dispatch.DEFAULT_ON_PROXY) {
        // throws the body's exception unchanged, not wrapped in InvocationTargetException
        return InvocationHandler.invokeDefault(proxy, method, args);
      }
      return invokeDirect(method, args);
    }

    private Object invokeDirect(Method method, Object[] args) throws Throwable {
      try {
        return method.invoke(delegate, args);
      } catch (InvocationTargetException e) {
        throw e.getCause();
      }
    }
  }
}
