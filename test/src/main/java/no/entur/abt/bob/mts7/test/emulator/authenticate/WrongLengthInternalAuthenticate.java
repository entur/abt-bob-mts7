package no.entur.abt.bob.mts7.test.emulator.authenticate;

import no.entur.abt.bob.mts7.test.emulator.InternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;

/**
 * Sabotage: the card rejects every length.
 */

public class WrongLengthInternalAuthenticate extends ScriptedCommandHandler implements InternalAuthenticate {

	public WrongLengthInternalAuthenticate() {
		super(StatusWords.WRONG_LENGTH);
	}
}
