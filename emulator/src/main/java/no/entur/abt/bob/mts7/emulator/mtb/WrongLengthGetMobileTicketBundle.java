package no.entur.abt.bob.mts7.emulator.mtb;

import no.entur.abt.bob.mts7.emulator.GetMobileTicketBundle;
import no.entur.abt.bob.mts7.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.emulator.StatusWords;

/**
 * Sabotage: the card rejects every length.
 */

public class WrongLengthGetMobileTicketBundle extends ScriptedCommandHandler implements GetMobileTicketBundle {

	public WrongLengthGetMobileTicketBundle() {
		super(StatusWords.WRONG_LENGTH);
	}
}
