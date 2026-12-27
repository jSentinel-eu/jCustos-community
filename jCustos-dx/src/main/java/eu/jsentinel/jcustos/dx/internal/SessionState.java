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
package eu.jsentinel.jcustos.dx.internal;

import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import eu.jsentinel.jcustos.session.SessionPolicy;
import eu.jsentinel.jcustos.session.SessionStore;

import java.time.Duration;

/**
 * Sub-aggregate of {@link BootstrapState} holding everything the
 * {@code .sessions(...)} sub-builder records during a fluent
 * bootstrap call.
 *
 * <p><strong>Internal API.</strong> Not part of the V00.72 public
 * surface.
 *
 * @since 00.73.00
 */
public final class SessionState {

  private SessionStore sessionStore;
  private boolean storeBackedRequested;
  private JCustosVersionStore securityVersionStore;
  private SubjectIdResolver<?> subjectIdResolver;
  private Duration idleTimeout;
  private Duration absoluteLifetime;
  private SessionPolicy<?> policy;
  private boolean timeoutConfigured;
  private boolean absoluteLifetimeConfigured;
  private boolean lifetimeBoundByToken;

  public SessionStore sessionStore() {
    return sessionStore;
  }

  public void sessionStore(SessionStore store) {
    this.sessionStore = store;
    this.storeBackedRequested = true;
  }

  /**
   * @return whether {@code .storeBacked(...)} was called at all, with or without a store -
   *         {@code .storeBacked(null)} is reported as {@code sessions/missing-store} (SL126,
   *         since 00.87.00) instead of passing as an empty selection
   */
  public boolean storeBackedRequested() {
    return storeBackedRequested;
  }

  public JCustosVersionStore securityVersionStore() {
    return securityVersionStore;
  }

  public void securityVersionStore(JCustosVersionStore store) {
    this.securityVersionStore = store;
  }

  public SubjectIdResolver<?> subjectIdResolver() {
    return subjectIdResolver;
  }

  public void subjectIdResolver(SubjectIdResolver<?> resolver) {
    this.subjectIdResolver = resolver;
  }

  public Duration idleTimeout() {
    return idleTimeout;
  }

  public boolean timeoutConfigured() {
    return timeoutConfigured;
  }

  public void idleTimeout(Duration timeout) {
    this.idleTimeout = timeout;
    this.timeoutConfigured = true;
  }

  public Duration absoluteLifetime() {
    return absoluteLifetime;
  }

  public boolean absoluteLifetimeConfigured() {
    return absoluteLifetimeConfigured;
  }

  public void absoluteLifetime(Duration lifetime) {
    this.absoluteLifetime = lifetime;
    this.absoluteLifetimeConfigured = true;
  }

  public SessionPolicy<?> policy() {
    return policy;
  }

  public void policy(SessionPolicy<?> policy) {
    this.policy = policy;
  }

  /**
   * @return whether {@code .sessions(s -> s.lifetimeBoundByToken())} declared that the REST
   *         tokens carry their own lifetime (SC015, since 00.87.00)
   */
  public boolean lifetimeBoundByToken() {
    return lifetimeBoundByToken;
  }

  public void lifetimeBoundByToken(boolean bound) {
    this.lifetimeBoundByToken = bound;
  }

  /**
   * @return {@code true} when any selection method ran at all —
   *         {@code .sessions(s -> {})} returns {@code false} here
   */
  public boolean hasAnySelection() {
    return storeBackedRequested
        || securityVersionStore != null
        || subjectIdResolver != null
        || timeoutConfigured
        || absoluteLifetimeConfigured
        || policy != null
        || lifetimeBoundByToken;
  }
}
