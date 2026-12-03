package no.entur.abt.bob.mts7.emulator.authenticate;

import no.entur.abt.bob.mts7.emulator.InternalAuthenticate;
import no.entur.abt.bob.mts7.emulator.ScriptedCommandHandler;

/**
 * Sabotage: the card does not respond.
 */

public class LostInternalAuthenticate extends ScriptedCommandHandler implements InternalAuthenticate {

	public LostInternalAuthenticate() {
		super(LOST);
	}
}
