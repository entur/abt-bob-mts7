package no.entur.abt.bob.mts7.test.emulator.mtb;

import no.entur.abt.bob.mts7.test.emulator.GetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;

/**
 * Sabotage: the card does not respond.
 */

public class LostGetMobileTicketBundle extends ScriptedCommandHandler implements GetMobileTicketBundle {

	public LostGetMobileTicketBundle() {
		super(LOST);
	}
}
