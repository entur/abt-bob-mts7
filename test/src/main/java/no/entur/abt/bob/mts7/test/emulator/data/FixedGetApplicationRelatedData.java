package no.entur.abt.bob.mts7.test.emulator.data;

import no.entur.abt.bob.mts7.test.emulator.GetApplicationRelatedData;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;

/**
 * The card answers the command with a response which is given, every time: whatever a test needs which the other implementations do not have.
 */

public class FixedGetApplicationRelatedData extends ScriptedCommandHandler implements GetApplicationRelatedData {

	/**
	 * @param response the response APDU, with its status word
	 */

	public FixedGetApplicationRelatedData(byte[] response) {
		super(response.clone());
	}
}
