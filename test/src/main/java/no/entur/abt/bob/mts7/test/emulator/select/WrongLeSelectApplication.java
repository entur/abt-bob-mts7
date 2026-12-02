package no.entur.abt.bob.mts7.test.emulator.select;

import no.entur.abt.bob.mts7.test.emulator.SelectApplication;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;

/**
 * Sabotage: the card asks for another Le, and then rejects that length.
 */

public class WrongLeSelectApplication extends ScriptedCommandHandler implements SelectApplication {

	public WrongLeSelectApplication() {
		super(StatusWords.wrongLe(0x10), StatusWords.WRONG_LENGTH);
	}
}
