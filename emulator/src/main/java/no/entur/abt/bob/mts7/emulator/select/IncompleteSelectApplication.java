package no.entur.abt.bob.mts7.emulator.select;

import no.entur.abt.bob.mts7.emulator.SelectApplication;
import no.entur.abt.bob.mts7.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.emulator.StatusWords;

/**
 * Sabotage: the card returns a part of its response and says that there is more, but does not return the rest with any length of GET RESPONSE.
 */

public class IncompleteSelectApplication extends ScriptedCommandHandler implements SelectApplication {

	public IncompleteSelectApplication() {
		super(null, responses(StatusWords.append(new byte[16], StatusWords.more(0x10))), responses(StatusWords.WRONG_LENGTH));
	}
}
