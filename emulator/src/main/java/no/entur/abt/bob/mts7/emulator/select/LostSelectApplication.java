package no.entur.abt.bob.mts7.emulator.select;

import no.entur.abt.bob.mts7.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.emulator.SelectApplication;

/**
 * Sabotage: the card does not respond.
 */

public class LostSelectApplication extends ScriptedCommandHandler implements SelectApplication {

	public LostSelectApplication() {
		super(LOST);
	}
}
