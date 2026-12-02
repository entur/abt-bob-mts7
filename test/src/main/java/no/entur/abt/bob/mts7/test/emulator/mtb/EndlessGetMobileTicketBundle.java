package no.entur.abt.bob.mts7.test.emulator.mtb;

import no.entur.abt.bob.mts7.test.emulator.GetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;

/**
 * Sabotage: the card answers the command, and every GET RESPONSE after it, with nothing but that there is more, for as long as the reader asks.
 */

public class EndlessGetMobileTicketBundle extends ScriptedCommandHandler implements GetMobileTicketBundle {

	public EndlessGetMobileTicketBundle() {
		super(null, responses(StatusWords.more(0)), responses(StatusWords.more(0)));
	}
}
