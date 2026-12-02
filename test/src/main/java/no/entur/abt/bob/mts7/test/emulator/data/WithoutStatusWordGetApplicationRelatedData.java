package no.entur.abt.bob.mts7.test.emulator.data;

import no.entur.abt.bob.mts7.test.emulator.GetApplicationRelatedData;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;

/**
 * Sabotage: the card answers with a single byte, which is too short to be a status word.
 */

public class WithoutStatusWordGetApplicationRelatedData extends ScriptedCommandHandler implements GetApplicationRelatedData {

	public WithoutStatusWordGetApplicationRelatedData() {
		super(new byte[] { (byte) 0x90 });
	}
}
