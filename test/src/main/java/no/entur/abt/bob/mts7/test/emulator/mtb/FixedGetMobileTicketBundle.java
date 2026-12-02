package no.entur.abt.bob.mts7.test.emulator.mtb;

import no.entur.abt.bob.mts7.test.emulator.GetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;

/**
 * The card answers the command with a response which is given, every time: whatever a test needs which the other implementations do not have.
 */

public class FixedGetMobileTicketBundle extends ScriptedCommandHandler implements GetMobileTicketBundle {

	/**
	 * @param response the response APDU, with its status word
	 */

	public FixedGetMobileTicketBundle(byte[] response) {
		super(response.clone());
	}
}
