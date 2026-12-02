package no.entur.abt.bob.mts7.test.emulator.select;

import no.entur.abt.bob.mts7.test.emulator.SelectApplication;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;

/**
 * Sabotage: the card answers with a single byte, which is too short to be a status word.
 */

public class WithoutStatusWordSelectApplication extends ScriptedCommandHandler implements SelectApplication {

	public WithoutStatusWordSelectApplication() {
		super(new byte[] { (byte) 0x90 });
	}
}
