package no.entur.abt.bob.mts7.emulator.data;

import no.entur.abt.bob.mts7.emulator.GetApplicationRelatedData;
import no.entur.abt.bob.mts7.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.emulator.StatusWords;

/**
 * Sabotage: the card rejects every length.
 */

public class WrongLengthGetApplicationRelatedData extends ScriptedCommandHandler implements GetApplicationRelatedData {

	public WrongLengthGetApplicationRelatedData() {
		super(StatusWords.WRONG_LENGTH);
	}
}
