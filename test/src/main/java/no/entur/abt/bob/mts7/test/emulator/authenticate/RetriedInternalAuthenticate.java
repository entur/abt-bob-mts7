package no.entur.abt.bob.mts7.test.emulator.authenticate;

import no.entur.abt.bob.mts7.test.emulator.InternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;
import no.entur.abt.bob.mts7.test.emulator.CardCommandHandler;

/**
 * Not a sabotage: the card asks for another Le to the first command, and then signs as a valid card does.
 */

public class RetriedInternalAuthenticate extends ScriptedCommandHandler implements InternalAuthenticate {

	/**
	 * @param valid what the card does when it is asked again
	 */

	public RetriedInternalAuthenticate(CardCommandHandler valid) {
		super(valid, responses(StatusWords.wrongLe(0x40), VALID), null);
	}
}
