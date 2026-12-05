package no.entur.abt.bob.mts7.emulator.authenticate;

import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardResources;

/**
 * Cloned: the card has the certificate of a card, but not its private key, so it signs with another private key, which is generated here.
 */

public class ClonedInternalAuthenticate extends SigningInternalAuthenticate {

	public ClonedInternalAuthenticate(EmulatedMts7CardResources resources) {
		super(resources, (resources.isEc() ? EmulatedMts7CardIssuer.generateEcKeyPair(resources.getRandom())
				: EmulatedMts7CardIssuer.generateRsaKeyPair(resources.getRandom())).getPrivate());
	}
}
