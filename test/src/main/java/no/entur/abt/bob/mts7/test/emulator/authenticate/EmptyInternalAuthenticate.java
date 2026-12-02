package no.entur.abt.bob.mts7.test.emulator.authenticate;

import no.entur.abt.bob.mts7.test.emulator.InternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;

/**
 * Sabotage: the card says that the command was successful, but returns no signature.
 */

public class EmptyInternalAuthenticate extends ScriptedCommandHandler implements InternalAuthenticate {

	public EmptyInternalAuthenticate() {
		super(StatusWords.SUCCESS);
	}
}
