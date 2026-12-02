package no.entur.abt.bob.mts7.test.emulator.mtb;

import no.entur.abt.bob.mts7.test.emulator.GetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;

/**
 * Sabotage: the card answers the command with a status word, and nothing else, every time: for example 6A88 (referenced data not found) or 6985
 * (conditions of use not satisfied).
 */

public class StatusWordGetMobileTicketBundle extends ScriptedCommandHandler implements GetMobileTicketBundle {

	/**
	 * @param statusWord the status word, for example 0x6A88
	 */

	public StatusWordGetMobileTicketBundle(int statusWord) {
		super(new byte[] { (byte) (statusWord >>> 8), (byte) statusWord });
	}
}
