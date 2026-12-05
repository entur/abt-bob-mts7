package no.entur.abt.bob.mts7.emulator.select;

import no.entur.abt.bob.mts7.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.emulator.SelectApplication;
import no.entur.abt.bob.mts7.emulator.StatusWords;

/**
 * Sabotage: the card asks for another Le, and then rejects that length.
 */

public class WrongLeSelectApplication extends ScriptedCommandHandler implements SelectApplication {

	public WrongLeSelectApplication() {
		super(StatusWords.wrongLe(0x10), StatusWords.WRONG_LENGTH);
	}
}
