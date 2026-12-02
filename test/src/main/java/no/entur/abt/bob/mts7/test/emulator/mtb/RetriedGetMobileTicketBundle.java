package no.entur.abt.bob.mts7.test.emulator.mtb;

import no.entur.abt.bob.mts7.test.emulator.GetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;
import no.entur.abt.bob.mts7.test.emulator.CardCommandHandler;

/**
 * Not a sabotage: the card rejects the length of the first command, and then returns its MTB as a valid card does.
 */

public class RetriedGetMobileTicketBundle extends ScriptedCommandHandler implements GetMobileTicketBundle {

	/**
	 * @param valid what the card does when it is asked again
	 */

	public RetriedGetMobileTicketBundle(CardCommandHandler valid) {
		super(valid, responses(StatusWords.WRONG_LENGTH, VALID), null);
	}
}
