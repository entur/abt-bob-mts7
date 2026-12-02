package no.entur.abt.bob.mts7.test.emulator.mtb;

import no.entur.abt.bob.mts7.test.emulator.GetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;

/**
 * Sabotage: the card asks for another Le, and then rejects that length.
 */

public class WrongLeGetMobileTicketBundle extends ScriptedCommandHandler implements GetMobileTicketBundle {

	public WrongLeGetMobileTicketBundle() {
		super(StatusWords.wrongLe(0x40), StatusWords.WRONG_LENGTH);
	}
}
