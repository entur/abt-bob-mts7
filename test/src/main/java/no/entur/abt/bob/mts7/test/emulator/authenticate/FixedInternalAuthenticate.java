package no.entur.abt.bob.mts7.test.emulator.authenticate;

import no.entur.abt.bob.mts7.test.emulator.InternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;

/**
 * The card answers the command with a response which is given, every time: whatever a test needs which the other implementations do not have.
 */

public class FixedInternalAuthenticate extends ScriptedCommandHandler implements InternalAuthenticate {

	/**
	 * @param response the response APDU, with its status word
	 */

	public FixedInternalAuthenticate(byte[] response) {
		super(response.clone());
	}
}
