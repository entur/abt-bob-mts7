package no.entur.abt.bob.mts7.emulator.authenticate;

import no.entur.abt.bob.mts7.emulator.InternalAuthenticate;
import no.entur.abt.bob.mts7.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.emulator.StatusWords;

/**
 * Sabotage: the card rejects every length.
 */

public class WrongLengthInternalAuthenticate extends ScriptedCommandHandler implements InternalAuthenticate {

	public WrongLengthInternalAuthenticate() {
		super(StatusWords.WRONG_LENGTH);
	}
}
