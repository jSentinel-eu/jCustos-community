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

/** Test fixture (SB44): a source class whose wrapper name is taken by a hand-written class. */
public class FixtureHandWrittenSource {

  /** The method the index lists as guarded. */
  public String open() {
    return "open";
  }
}
