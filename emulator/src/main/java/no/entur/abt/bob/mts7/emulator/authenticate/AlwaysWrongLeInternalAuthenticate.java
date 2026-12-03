package no.entur.abt.bob.mts7.emulator.authenticate;

import no.entur.abt.bob.mts7.emulator.InternalAuthenticate;
import no.entur.abt.bob.mts7.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.emulator.StatusWords;

/**
 * Sabotage: the card asks for another Le every time.
 */

public class AlwaysWrongLeInternalAuthenticate extends ScriptedCommandHandler implements InternalAuthenticate {

	public AlwaysWrongLeInternalAuthenticate() {
		super(StatusWords.wrongLe(0x40));
	}
}
