package no.entur.abt.bob.mts7.emulator.select;

import no.entur.abt.bob.mts7.emulator.SelectApplication;
import no.entur.abt.bob.mts7.emulator.ScriptedCommandHandler;

/**
 * Sabotage: the card does not respond.
 */

public class LostSelectApplication extends ScriptedCommandHandler implements SelectApplication {

	public LostSelectApplication() {
		super(LOST);
	}
}
