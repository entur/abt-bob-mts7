package no.entur.abt.bob.mts7.example;

import org.assertj.core.api.AbstractAssert;

import no.entur.abt.bob.mts7.core.Mts7Card;

/**
 * Assertions on a card which a verifier returned.
 */

public class Mts7CardAssert extends AbstractAssert<Mts7CardAssert, Mts7Card> {

	public Mts7CardAssert(Mts7Card actual) {
		super(actual, Mts7CardAssert.class);
	}

	/**
	 * The card proved that it has the private key for the public key in its certificate (door 3), and its certificate was signed by its issuer (door 2).
	 *
	 * @return this
	 */

	public Mts7CardAssert isVerified() {
		isNotNull();
		if (!actual.isVerifiedPrivateKeyPresent()) {
			failWithMessage("Expected the card to have proved that it has its private key, but it has not");
		}
		if (!actual.isVerifiedTrustChain()) {
			failWithMessage("Expected the trust chain of the card to be verified, but it is not");
		}
		return this;
	}
}
