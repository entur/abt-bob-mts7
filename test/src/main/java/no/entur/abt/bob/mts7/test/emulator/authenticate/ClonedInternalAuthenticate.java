package no.entur.abt.bob.mts7.test.emulator.authenticate;

import no.entur.abt.bob.mts7.test.emulator.Mts7CardResources;
import no.entur.abt.bob.mts7.test.emulator.TestIssuer;

/**
 * Cloned: the card has the certificate of a card, but not its private key, so it signs with another private key, which is generated here.
 */

public class ClonedInternalAuthenticate extends SigningInternalAuthenticate {

	public ClonedInternalAuthenticate(Mts7CardResources resources) {
		super(resources, (resources.isEc() ? TestIssuer.generateEcKeyPair(resources.getRandom()) : TestIssuer.generateRsaKeyPair(2048, resources.getRandom())).getPrivate());
	}
}
