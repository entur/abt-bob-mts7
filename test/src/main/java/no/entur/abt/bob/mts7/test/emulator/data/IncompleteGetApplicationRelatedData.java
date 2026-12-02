package no.entur.abt.bob.mts7.test.emulator.data;

import no.entur.abt.bob.mts7.test.emulator.GetApplicationRelatedData;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;

/**
 * Sabotage: the card says that there is more, but does not return it with any length of GET RESPONSE.
 */

public class IncompleteGetApplicationRelatedData extends ScriptedCommandHandler implements GetApplicationRelatedData {

	public IncompleteGetApplicationRelatedData() {
		super(null, responses(StatusWords.more(0)), responses(StatusWords.WRONG_LENGTH));
	}
}
