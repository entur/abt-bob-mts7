package no.entur.abt.bob.mts7.test.emulator.mtb;

import no.entur.abt.bob.mts7.test.emulator.GetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;

/**
 * Sabotage: the card answers with a single byte, which is too short to be a status word.
 */

public class WithoutStatusWordGetMobileTicketBundle extends ScriptedCommandHandler implements GetMobileTicketBundle {

	public WithoutStatusWordGetMobileTicketBundle() {
		super(new byte[] { (byte) 0x90 });
	}
}
