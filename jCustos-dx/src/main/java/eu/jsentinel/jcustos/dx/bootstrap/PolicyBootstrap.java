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
package eu.jsentinel.jcustos.dx.bootstrap;

import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.policy.spi.PolicyRegistry;
import eu.jsentinel.jcustos.policy.spi.ResourceResolver;
import eu.jsentinel.jcustos.policy.spi.ResourceResolverRegistry;

/**
 * Policy sub-builder of the fluent bootstrap.
 *
 * <p><strong>V00.73 status:</strong> typed surface (Konzept §8).
 * Replaces the V00.72 untyped {@code register(Object)} placeholder.
 *
 * <ul>
 *   <li>{@link #register(Policy)} — adds a policy to whatever
 *       registry is active (custom via {@link #registry(PolicyRegistry)}
 *       or the default {@code JCustosServiceResolver.policyRegistry()}).
 *       A name may be registered once: a second policy of the same name,
 *       in this builder or already in the active registry, is not
 *       registered - the first stays in force - and is reported as
 *       {@code policies/duplicate-policy}, a WARNING in DEVELOPMENT and
 *       COMMUNITY_DEFAULTS; in STRICT and PRODUCTION it is an ERROR and the
 *       start is refused before anything is registered (SL024, SL024-D2,
 *       since 00.87.00). The same {@link Policy} instance once more - a
 *       second {@code install()} with the same configuration - is no
 *       collision and is skipped.</li>
 *   <li>{@link #resourceResolver(ResourceResolver)} — adds a resource
 *       resolver to whatever registry is active; a second resolver of a
 *       resource type is handled alike and reported as
 *       {@code policies/duplicate-resource-resolver}.</li>
 *   <li>The runtime report lists every policy and resolver in force with its
 *       implementation class, as {@code bootstrap-policy:<name>} and
 *       {@code bootstrap-resolver:<resourceType>} (SL124, since 00.87.00).</li>
 *   <li>{@link #registry(PolicyRegistry)} — replaces the active
 *       policy registry via
 *       {@code JCustosServiceResolver.setPolicyRegistry(...)}.</li>
 *   <li>{@link #resourceRegistry(ResourceResolverRegistry)} — same
 *       for resource resolvers.</li>
 * </ul>
 *
 * @since 00.72.00
 */
public interface PolicyBootstrap {

  PolicyBootstrap register(Policy policy);

  PolicyBootstrap resourceResolver(ResourceResolver<?> resolver);

  PolicyBootstrap registry(PolicyRegistry external);

  PolicyBootstrap resourceRegistry(ResourceResolverRegistry external);
}
