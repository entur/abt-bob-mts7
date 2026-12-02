package no.entur.abt.bob.mts7.test.emulator.mtb;

import no.entur.abt.bob.mts7.test.emulator.GetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;

/**
 * Sabotage: the card rejects every length.
 */

public class WrongLengthGetMobileTicketBundle extends ScriptedCommandHandler implements GetMobileTicketBundle {

	public WrongLengthGetMobileTicketBundle() {
		super(StatusWords.WRONG_LENGTH);
	}
}
