package no.entur.abt.bob.mts7.emulator.mtb;

import no.entur.abt.bob.mts7.emulator.GetMobileTicketBundle;
import no.entur.abt.bob.mts7.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.emulator.StatusWords;

/**
 * Sabotage: the card returns CBOR null as its MTB.
 */

public class NullGetMobileTicketBundle extends ScriptedCommandHandler implements GetMobileTicketBundle {

	public NullGetMobileTicketBundle() {
		super(StatusWords.success(new byte[] { (byte) 0xF6 }));
	}
}
