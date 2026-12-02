package no.entur.abt.bob.mts7.test.emulator.mtb;

import java.util.Arrays;

import no.entur.abt.bob.mts7.test.emulator.GetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;

/**
 * Sabotage: the card returns the first part of its MTB and says that there is more, but does not return the rest with any length of GET RESPONSE.
 */

public class IncompleteGetMobileTicketBundle extends ScriptedCommandHandler implements GetMobileTicketBundle {

	/**
	 * @param mtb    the CBOR encoded MTB
	 * @param length the number of bytes of it which the card returns
	 */

	public IncompleteGetMobileTicketBundle(byte[] mtb, int length) {
		super(null, responses(StatusWords.append(Arrays.copyOf(mtb, length), StatusWords.more(0))), responses(StatusWords.WRONG_LENGTH));
	}
}
