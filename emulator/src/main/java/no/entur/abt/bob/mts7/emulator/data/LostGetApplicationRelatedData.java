package no.entur.abt.bob.mts7.emulator.data;

import no.entur.abt.bob.mts7.emulator.GetApplicationRelatedData;
import no.entur.abt.bob.mts7.emulator.ScriptedCommandHandler;

/**
 * Sabotage: the card does not respond.
 */

public class LostGetApplicationRelatedData extends ScriptedCommandHandler implements GetApplicationRelatedData {

	public LostGetApplicationRelatedData() {
		super(LOST);
	}
}
