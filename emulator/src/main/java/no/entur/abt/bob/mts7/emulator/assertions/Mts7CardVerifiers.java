package no.entur.abt.bob.mts7.emulator.assertions;

import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;

/**
 * All the verifiers of the library: on the backend, where everything is read first and then verified, and on the device, where the card is verified while
 * it is read. The test gives them to the assertions which verify a card with all of them, as reading needs core and reader, which this artifact cannot
 * depend on.
 */

public interface Mts7CardVerifiers {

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
