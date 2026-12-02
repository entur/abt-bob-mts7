package no.entur.abt.bob.mts7.test.emulator.authenticate;

import no.entur.abt.bob.mts7.test.emulator.InternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;

/**
 * Sabotage: the card says that there is more, asks for another Le to GET RESPONSE, and then rejects that length.
 */

public class IncompleteAskingForLeInternalAuthenticate extends ScriptedCommandHandler implements InternalAuthenticate {

	public IncompleteAskingForLeInternalAuthenticate() {
		super(null, responses(StatusWords.more(0)), responses(StatusWords.wrongLe(0x10), StatusWords.WRONG_LENGTH));
	}
}
