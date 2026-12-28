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
package eu.jsentinel.jcustos.credential.propagation;


import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Objects;
import java.util.Optional;

/**
 * Thread-local bridge between the V00.74 wrapper (runtime
 * {@code PropagatingProxy} or compile-time {@code <Type>Propagating})
 * and the application's HTTP client. Since 00.84.30 the wrapper
 * {@link #open(Optional) open}s a {@link Scope} with the header the
 * strategy resolved for the annotated call - or with none - runs the
 * delegate inside it, and closes it in a try-with-resources block. The
 * HTTP client reads {@link #current()} just before sending and applies
 * it on the request.
 *
 * <p>Two-line interceptor pattern (JDK {@link java.net.http.HttpClient}):
 * <pre>{@code
 * OutboundHeaderContext.current()
 *     .ifPresent(h -> requestBuilder.header(h.name(), h.value()));
 * }</pre>
 *
 * <p><strong>A header applies to exactly the annotated call it was
 * resolved for (SB56, CWE-441, CWE-522).</strong> Single slot per thread,
 * never inherited by other threads. A scope replaces the slot for its
 * duration and restores the enclosing value when it closes, so nested
 * annotated calls on one thread each see their own header: an inner call
 * whose strategy resolves no header (an audience mismatch, an
 * unregistered strategy, a strategy that deliberately sends nothing) sees
 * <em>no</em> header, not the one of the enclosing call. Up to 00.84.20
 * the wrappers left the slot untouched in that case, so the inner HTTP
 * client sent the outer call's token to a service the strategy had just
 * refused it to.
 *
 * <p><strong>Methods without {@code @PropagateToken} (SC078, CWE-441, since
 * 00.87.00).</strong> A method of a wrapped gateway that carries no annotation -
 * neither on the method nor on its type - runs without a header too: the
 * wrappers open an empty scope for it, so a public lookup that is left
 * unannotated on purpose does not send the token of an enclosing annotated call
 * of another gateway. The generated {@code <Type>Propagating} wrapper keeps one
 * exception: called through {@code this} from an annotated method of the same
 * wrapper instance, an unannotated method belongs to that call and sees its
 * header ({@link #open(Optional, Object)}, {@link #isInnermostScopeOwnedBy(Object)}).
 *
 * <p><strong>The remaining limit of a thread-local slot.</strong> Every request
 * sent on the thread while an annotated call runs that does not go through a
 * wrapped gateway method - an inline request to a client that is not wrapped, a
 * {@code protected} or {@code private} helper the generated wrapper does not
 * override - carries the header of that call. Calls to other services from
 * inside an annotated call must go through a wrapped gateway.
 *
 * <p>The older {@link #bind(HeaderValue) bind} / {@link #clear()} pair
 * stays for existing callers and keeps its contract: a nested
 * {@code bind} raises, {@code clear} empties the slot. New code uses
 * {@link #open(Optional)}.
 *
 * @since 00.74.00
 */
public final class OutboundHeaderContext {

  private static final ThreadLocal<HeaderValue> SLOT = new ThreadLocal<>();
  /** SC078: the owner of the innermost open scope, {@code null} for none or an anonymous one. */
  private static final ThreadLocal<Object> OWNER = new ThreadLocal<>();

  private OutboundHeaderContext() {
    throw new AssertionError("no instances");
  }

  /**
   * Bind a header to the current thread. Prefer {@link #open(Optional)},
   * which nests and restores the enclosing header; {@code bind} refuses to
   * nest and {@link #clear()} does not restore anything.
   *
   * @param value the header to bind; non-null
   * @throws IllegalStateException if the slot is already bound — a
   *                                second bind without an intervening
   *                                {@link #clear()} is a programming error
   */
  public static void bind(HeaderValue value) {
    Objects.requireNonNull(value, "value");
    if (SLOT.get() != null) {
      throw new IllegalStateException(
          "OutboundHeaderContext already bound on this thread — nested bind() forbidden");
    }
    SLOT.set(value);
  }

  /**
   * @return the currently bound header, or empty
   */
  public static Optional<HeaderValue> current() {
    return Optional.ofNullable(SLOT.get());
  }

  /**
   * Reset the slot. Idempotent — repeated calls are no-ops. Counterpart of
   * {@link #bind(HeaderValue)}; a {@link Scope} restores the enclosing value
   * itself and needs no {@code clear}.
   */
  public static void clear() {
    SLOT.remove();
    OWNER.remove();
  }

  /**
   * Opens a scope in which {@link #current()} returns exactly {@code header}:
   * the header when present, nothing when empty - whatever an enclosing call
   * had bound (SB56). Closing the scope restores the value the slot held
   * when it was opened. Use it in a try-with-resources block on the thread
   * that runs the outbound call:
   * <pre>{@code
   * try (OutboundHeaderContext.Scope scope = OutboundHeaderContext.open(header)) {
   *   return delegate.call();
   * }
   * }</pre>
   *
   * <p>Scopes nest; close them in reverse order of opening, as
   * try-with-resources does. A {@link #bind(HeaderValue) bind} inside a scope
   * that carries a header raises as before; inside a scope without a header
   * it succeeds, and the matching {@link #clear()} leaves the scope to restore
   * the enclosing value.
   *
   * @param header the header resolved for the call, or empty for none; non-null
   * @return the open scope; close it on this thread
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public static Scope open(Optional<HeaderValue> header) {
    return openOwned(header, null);
  }

  /**
   * Opens a scope like {@link #open(Optional)} and records {@code owner} as its owner for
   * {@link #isInnermostScopeOwnedBy(Object)} (SC078). The generated {@code <Type>Propagating}
   * wrapper passes itself, so that a method it does not annotate can tell a call through
   * {@code this} from an annotated method of the same instance - which belongs to that call -
   * from a call out of another gateway, which must not see that gateway's header. The owner is
   * compared by identity and released when the scope closes.
   *
   * @param header the header resolved for the call, or empty for none; non-null
   * @param owner  the wrapper instance that opens the scope; non-null
   * @return the open scope; close it on this thread
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static Scope open(Optional<HeaderValue> header, Object owner) {
    return openOwned(header, Objects.requireNonNull(owner, "owner"));
  }

  /**
   * Whether the innermost open scope on this thread was opened by {@code owner} through
   * {@link #open(Optional, Object)} (SC078). A scope opened by {@link #open(Optional)}, by
   * {@code PropagatingProxy} or by another wrapper instance has another owner.
   *
   * @param owner the wrapper instance asking; compared by identity
   * @return {@code true} if the innermost scope belongs to {@code owner}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static boolean isInnermostScopeOwnedBy(Object owner) {
    return owner != null && OWNER.get() == owner;
  }

  private static Scope openOwned(Optional<HeaderValue> header, Object owner) {
    Objects.requireNonNull(header, "header");
    HeaderValue installed = header.orElse(null);
    Scope scope = new Scope(SLOT.get(), installed, OWNER.get(), Thread.currentThread());
    if (installed == null) {
      SLOT.remove();
    } else {
      SLOT.set(installed);
    }
    if (owner == null) {
      OWNER.remove();
    } else {
      OWNER.set(owner);
    }
    return scope;
  }

  /**
   * A header scope opened by {@link #open(Optional)}. Closing it restores the
   * value the slot held when it was opened; closing it twice has no effect.
   *
   * <p>If the slot no longer holds what the scope installed when it closes -
   * a {@link #bind(HeaderValue) bind} without its {@link #clear()}, a scope
   * closed out of order, or a {@link #clear()} that emptied a scope's header -
   * the scope empties the slot instead of restoring: no header is sent rather
   * than one that belongs to another call.
   *
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public static final class Scope implements AutoCloseable {

    private final HeaderValue previous;
    private final HeaderValue installed;
    private final Object previousOwner;
    private final Thread owner;
    private boolean closed;

    private Scope(HeaderValue previous, HeaderValue installed, Object previousOwner,
                  Thread owner) {
      this.previous = previous;
      this.installed = installed;
      this.previousOwner = previousOwner;
      this.owner = owner;
    }

    /**
     * Whether the scope is still open. Meant for the thread that opened it.
     *
     * @return {@code true} until {@link #close()} has run
     */
    public boolean isOpen() {
      return !closed;
    }

    /**
     * Restores the header that was current when the scope was opened.
     *
     * @throws IllegalStateException when called on a thread other than the one
     *                               that opened the scope; the slot of the
     *                               opening thread stays as it is
     */
    @Override
    public void close() {
      if (closed) {
        return;
      }
      if (Thread.currentThread() != owner) {
        throw new IllegalStateException(
            "OutboundHeaderContext.Scope closed on a thread that did not open it");
      }
      closed = true;
      // identity on purpose: the scope restores only over the very value it installed
      if (SLOT.get() == installed && previous != null) {
        SLOT.set(previous);
      } else {
        SLOT.remove();
      }
      if (previousOwner != null) {
        OWNER.set(previousOwner);
      } else {
        OWNER.remove();
      }
    }
  }
}
