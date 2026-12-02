package no.entur.abt.bob.mts7.test.reader;

import no.entur.abt.bob.mts7.core.Mts7Card;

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
