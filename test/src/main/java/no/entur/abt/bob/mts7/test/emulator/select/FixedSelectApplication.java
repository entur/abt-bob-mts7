package no.entur.abt.bob.mts7.test.emulator.select;

import no.entur.abt.bob.mts7.test.emulator.SelectApplication;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;

/**
 * The card answers the command with a response which is given, every time: whatever a test needs which the other implementations do not have.
 */

public class FixedSelectApplication extends ScriptedCommandHandler implements SelectApplication {

	/**
	 * @param response the response APDU, with its status word
	 */

	public FixedSelectApplication(byte[] response) {
		super(response.clone());
	}
}
