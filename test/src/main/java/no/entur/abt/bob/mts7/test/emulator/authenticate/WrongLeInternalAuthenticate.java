package no.entur.abt.bob.mts7.test.emulator.authenticate;

import no.entur.abt.bob.mts7.test.emulator.InternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;

/**
 * Sabotage: the card asks for another Le, and then rejects that length.
 */

public class WrongLeInternalAuthenticate extends ScriptedCommandHandler implements InternalAuthenticate {

	public WrongLeInternalAuthenticate() {
		super(StatusWords.wrongLe(0x40), StatusWords.WRONG_LENGTH);
	}
}
