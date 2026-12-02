package no.entur.abt.bob.mts7.emulator.authenticate;

import no.entur.abt.bob.mts7.emulator.InternalAuthenticate;
import no.entur.abt.bob.mts7.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.emulator.StatusWords;

/**
 * Sabotage: the card says that there is more, but does not return its signature with any length of GET RESPONSE.
 */

public class IncompleteInternalAuthenticate extends ScriptedCommandHandler implements InternalAuthenticate {

	public IncompleteInternalAuthenticate() {
		super(null, responses(StatusWords.more(0)), responses(StatusWords.WRONG_LENGTH));
	}
}
