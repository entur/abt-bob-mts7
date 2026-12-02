package no.entur.abt.bob.mts7.test.emulator.data;

import no.entur.abt.bob.mts7.test.emulator.GetApplicationRelatedData;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;

/**
 * Sabotage: the card rejects every length.
 */

public class WrongLengthGetApplicationRelatedData extends ScriptedCommandHandler implements GetApplicationRelatedData {

	public WrongLengthGetApplicationRelatedData() {
		super(StatusWords.WRONG_LENGTH);
	}
}
