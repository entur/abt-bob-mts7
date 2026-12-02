package no.entur.abt.bob.mts7.test.assertions;

import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7Card;

/**
 * Reads and verifies a card in both of the ways which the library offers: on the backend, where everything is read first and then verified, and on the
 * device, where the card is verified while it is read. The test gives it to the assertions which read a card both ways, as reading needs the verifiers of
 * core and reader, which this artifact cannot depend on.
 */

public interface BothWaysMts7CardVerifier {

	/**
	 * Read everything of a card, as a reader does, then verify it, as a backend does.
	 *
	 * @param card the card
	 * @return the verified card
	 * @throws Exception if the card could not be read, or is not verified
	 */

	Mts7Card verifyOnBackend(EmulatedMts7Card card) throws Exception;

	/**
	 * Verify a card while it is read, as a device does.
	 *
	 * @param card the card
	 * @return the verified card
	 * @throws Exception if the card could not be read, or is not verified
	 */

	Mts7Card verifyOnDevice(EmulatedMts7Card card) throws Exception;
}
