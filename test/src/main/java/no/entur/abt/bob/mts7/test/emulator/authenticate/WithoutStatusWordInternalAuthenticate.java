package no.entur.abt.bob.mts7.test.emulator.authenticate;

import no.entur.abt.bob.mts7.test.emulator.InternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;

/**
 * Sabotage: the card answers with a single byte, which is too short to be a status word.
 */

public class WithoutStatusWordInternalAuthenticate extends ScriptedCommandHandler implements InternalAuthenticate {

	public WithoutStatusWordInternalAuthenticate() {
		super(new byte[] { (byte) 0x90 });
	}
}
