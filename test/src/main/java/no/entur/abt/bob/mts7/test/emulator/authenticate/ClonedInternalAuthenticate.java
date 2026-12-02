package no.entur.abt.bob.mts7.test.emulator.authenticate;

import no.entur.abt.bob.mts7.test.emulator.EmulatedCard;
import no.entur.abt.bob.mts7.test.emulator.TestIssuer;

/**
 * Cloned: the card has the certificate of a card, but not its private key, so it signs with another private key, which is generated here.
 */

public class ClonedInternalAuthenticate extends SigningInternalAuthenticate {

	public ClonedInternalAuthenticate(EmulatedCard card) {
		super(card, (card.isEc() ? TestIssuer.generateEcKeyPair() : TestIssuer.generateRsaKeyPair()).getPrivate());
	}
}
