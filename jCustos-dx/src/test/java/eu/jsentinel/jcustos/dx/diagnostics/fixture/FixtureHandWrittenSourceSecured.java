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
package eu.jsentinel.jcustos.dx.diagnostics.fixture;

/**
 * Test fixture (SB44): a hand-written class under the wrapper name of
 * {@link FixtureHandWrittenSource} - it declares the listed method but carries no marker of
 * jCustos-processor, so nothing proves that it guards anything.
 */
public final class FixtureHandWrittenSourceSecured extends FixtureHandWrittenSource {

  @Override
  public String open() {
    return super.open();
  }
}
