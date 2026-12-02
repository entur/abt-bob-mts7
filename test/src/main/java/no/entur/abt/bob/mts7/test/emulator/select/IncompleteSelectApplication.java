package no.entur.abt.bob.mts7.test.emulator.select;

import no.entur.abt.bob.mts7.test.emulator.SelectApplication;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;

/**
 * Sabotage: the card returns a part of its response and says that there is more, but does not return the rest with any length of GET RESPONSE.
 */

public class IncompleteSelectApplication extends ScriptedCommandHandler implements SelectApplication {

	public IncompleteSelectApplication() {
		super(null, responses(StatusWords.append(new byte[16], StatusWords.more(0x10))), responses(StatusWords.WRONG_LENGTH));
	}
}
