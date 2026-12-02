package no.entur.abt.bob.mts7.emulator.mtb;

import no.entur.abt.bob.mts7.emulator.GetMobileTicketBundle;
import no.entur.abt.bob.mts7.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.emulator.StatusWords;

/**
 * Sabotage: the card asks for another Le, and then rejects that length.
 */

public class WrongLeGetMobileTicketBundle extends ScriptedCommandHandler implements GetMobileTicketBundle {

	public WrongLeGetMobileTicketBundle() {
		super(StatusWords.wrongLe(0x40), StatusWords.WRONG_LENGTH);
	}
}
