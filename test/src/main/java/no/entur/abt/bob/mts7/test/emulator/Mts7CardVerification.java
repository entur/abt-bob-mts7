package no.entur.abt.bob.mts7.test.emulator;

import no.entur.abt.bob.mts7.api.Mts7Card;

/**
 * A way of reading and verifying a card: on the backend, where everything is read first and then verified, or on the device, where the card is verified
 * while it is read. It is given by the test, as reading needs the verifiers of core and reader.
 */

@FunctionalInterface
public interface Mts7CardVerification {

	/**
	 * Read and verify the card.
	 *
	 * @param card the card
	 * @return the verified card
	 * @throws Exception if the card could not be read, or is not verified
	 */

	Mts7Card verify(EmulatedMts7Card card) throws Exception;
}
