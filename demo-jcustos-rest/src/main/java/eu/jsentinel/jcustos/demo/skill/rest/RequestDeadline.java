package eu.jsentinel.jcustos.demo.skill.rest;

import com.sun.net.httpserver.HttpExchange;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/**
 * SB78 (CWE-400, CWE-770): a time budget for every blocking step a request
 * handler takes on its connection - reading the body, writing the answer and
 * the drain of an unread body the JDK server performs when the exchange is
 * closed.
 *
 * <p>The budget is a total for the step, not an idle timeout: a client that
 * trickles one byte every few hundred milliseconds keeps a read busy without
 * ever being idle, and is cut off all the same. When the budget runs out the
 * timer interrupts the handler thread; the JDK server reads and writes
 * through a blocking {@link java.nio.channels.SocketChannel}, an
 * interruptible channel, so the blocked call fails and the connection is
 * closed. The interrupt is confined to the step: the thread is only
 * interrupted while it is inside {@link #run(IoStep)}, and an interrupt set by
 * the timer is cleared when the step ends.
 *
 * <p>The pattern needs a handler executor of its own - {@link RestServer}
 * runs every exchange on a virtual thread. With the JDK default executor the
 * handler runs on the server's single dispatcher thread, which must never be
 * interrupted.
 *
 * <p>The {@link Router} attaches its deadline to every exchange
 * ({@link #attachTo(HttpExchange)}), so the static helpers the handlers call
 * - {@link Router#readBody}, {@link Router#respond}, {@link Router#respondJson}
 * - find it with {@link #attachedTo(HttpExchange)}.
 */
final class RequestDeadline {

  /** No budget: every step runs as long as it takes (routers built without a timer). */
  static final RequestDeadline UNBOUNDED = new RequestDeadline(null, null);

  /** Exchange attribute that carries the deadline to the static helpers of the {@link Router}. */
  static final String ATTRIBUTE = "jcustos.requestDeadline";

  private final ScheduledExecutorService timer;
  private final Duration budget;

  private RequestDeadline(ScheduledExecutorService timer, Duration budget) {
    this.timer = timer;
    this.budget = budget;
  }

  /**
   * @param timer  the scheduler that fires the interrupts; non-null
   * @param budget the time each step may take; positive
   * @return a deadline that bounds every step by {@code budget}
   */
  static RequestDeadline of(ScheduledExecutorService timer, Duration budget) {
    Objects.requireNonNull(timer, "timer");
    Objects.requireNonNull(budget, "budget");
    if (budget.isNegative() || budget.isZero()) {
      throw new IllegalArgumentException("budget must be positive, was " + budget);
    }
    return new RequestDeadline(timer, budget);
  }

  /**
   * The deadline attached to the exchange, or {@link #UNBOUNDED} when none is.
   *
   * @param exchange the exchange
   * @return its deadline
   */
  static RequestDeadline attachedTo(HttpExchange exchange) {
    return exchange.getAttribute(ATTRIBUTE) instanceof RequestDeadline deadline
        ? deadline : UNBOUNDED;
  }

  /**
   * Attaches this deadline to the exchange, for the static helpers of the
   * {@link Router}.
   *
   * @param exchange the exchange
   */
  void attachTo(HttpExchange exchange) {
    exchange.setAttribute(ATTRIBUTE, this);
  }

  /** @return the budget of one step, or {@code null} when unbounded */
  Duration budget() {
    return budget;
  }

  /**
   * Runs one blocking step on the connection within the budget.
   *
   * @param step the step
   * @param <T>  its result type
   * @return the step's result
   * @throws InterruptedIOException when the budget ran out during the step;
   *                                the connection has been closed by then
   * @throws IOException            when the step failed otherwise
   */
  <T> T run(IoStep<T> step) throws IOException {
    if (timer == null) {
      return step.run();
    }
    Watch watch = new Watch(Thread.currentThread());
    ScheduledFuture<?> expiry = timer.schedule(watch::expire, budget.toNanos(),
        TimeUnit.NANOSECONDS);
    try {
      return step.run();
    } catch (IOException failure) {
      if (watch.expired()) {
        InterruptedIOException timedOut = new InterruptedIOException(
            "request step exceeded its budget of " + budget);
        timedOut.initCause(failure);
        throw timedOut;
      }
      throw failure;
    } finally {
      expiry.cancel(false);
      watch.disarm();
    }
  }

  /**
   * Runs one blocking step without a result within the budget.
   *
   * @param step the step
   * @throws IOException as {@link #run(IoStep)}
   */
  void runVoid(IoAction step) throws IOException {
    run(() -> {
      step.run();
      return null;
    });
  }

  /** A blocking step with a result. */
  @FunctionalInterface
  interface IoStep<T> {
    T run() throws IOException;
  }

  /** A blocking step without a result. */
  @FunctionalInterface
  interface IoAction {
    void run() throws IOException;
  }

  /**
   * The link between the timer and the handler thread. The monitor makes
   * "interrupt" and "the step has ended" mutually exclusive, so the timer
   * never interrupts the thread after the step, and the step clears only an
   * interrupt the timer set.
   */
  private static final class Watch {
    private final Thread thread;
    private boolean armed = true;
    private boolean expired;

    Watch(Thread thread) {
      this.thread = thread;
    }

    synchronized void expire() {
      if (armed) {
        expired = true;
        thread.interrupt();
      }
    }

    synchronized boolean expired() {
      return expired;
    }

    synchronized void disarm() {
      armed = false;
      if (expired) {
        // runs on the handler thread: clears the interrupt the timer set, nothing else
        Thread.interrupted();
      }
    }
  }
}
