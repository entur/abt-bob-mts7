package no.entur.abt.bob.mts7.emulator.select;

import no.entur.abt.bob.mts7.emulator.SelectApplication;
import no.entur.abt.bob.mts7.emulator.ScriptedCommandHandler;

/**
 * Sabotage: the card answers with a single byte, which is too short to be a status word.
 */

public class WithoutStatusWordSelectApplication extends ScriptedCommandHandler implements SelectApplication {

	public WithoutStatusWordSelectApplication() {
		super(new byte[] { (byte) 0x90 });
	}
}
