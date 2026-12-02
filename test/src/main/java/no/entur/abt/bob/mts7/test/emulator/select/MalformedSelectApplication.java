package no.entur.abt.bob.mts7.test.emulator.select;

import no.entur.abt.bob.mts7.test.emulator.SelectApplication;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;

/**
 * Sabotage: the card returns a response of its own, for example one which is not well-formed.
 */

public class MalformedSelectApplication extends ScriptedCommandHandler implements SelectApplication {

	/**
	 * @param response the response APDU
	 */

	public MalformedSelectApplication(byte[] response) {
		super(response);
	}
}
