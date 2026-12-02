package no.entur.abt.bob.mts7.test.emulator.authenticate;

import no.entur.abt.bob.mts7.test.emulator.InternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;

/**
 * Sabotage: the card asks for another Le every time.
 */

public class AlwaysWrongLeInternalAuthenticate extends ScriptedCommandHandler implements InternalAuthenticate {

	public AlwaysWrongLeInternalAuthenticate() {
		super(StatusWords.wrongLe(0x40));
	}
}
