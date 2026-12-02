package no.entur.abt.bob.mts7.test.emulator.select;

import no.entur.abt.bob.mts7.test.emulator.SelectApplication;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;

/**
 * Sabotage: the card does not respond.
 */

public class LostSelectApplication extends ScriptedCommandHandler implements SelectApplication {

	public LostSelectApplication() {
		super(LOST);
	}
}
