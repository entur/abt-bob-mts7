package no.entur.abt.bob.mts7.test.emulator.authenticate;

import no.entur.abt.bob.mts7.test.emulator.InternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;

/**
 * Sabotage: the card does not respond.
 */

public class LostInternalAuthenticate extends ScriptedCommandHandler implements InternalAuthenticate {

	public LostInternalAuthenticate() {
		super(LOST);
	}
}
