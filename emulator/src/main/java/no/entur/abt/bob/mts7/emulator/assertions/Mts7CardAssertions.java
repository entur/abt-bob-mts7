package no.entur.abt.bob.mts7.emulator.assertions;

import no.entur.abt.bob.mts7.api.Mts7Card;

/**
 * Where the assertions on a card which a verifier returned start.
 */

public final class Mts7CardAssertions {

	/**
	 * @param card a card which a verifier returned
	 * @return the assertions
	 */

	public static Mts7CardAssert assertThat(Mts7Card card) {
		return new Mts7CardAssert(card);
	}

	private Mts7CardAssertions() {
	}
}
