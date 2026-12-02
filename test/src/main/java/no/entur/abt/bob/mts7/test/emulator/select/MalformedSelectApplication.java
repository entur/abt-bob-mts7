package no.entur.abt.bob.mts7.test.emulator.select;

import no.entur.abt.bob.mts7.test.emulator.SelectApplication;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;

/**
 * Sabotage: the card returns a response which is not well-formed.
 */

public class MalformedSelectApplication extends ScriptedCommandHandler implements SelectApplication {

	/**
	 * A response which is not well-formed: a File Management Data template which is followed by half a data object.
	 */

	public MalformedSelectApplication() {
		super(new byte[] { 0x64, 0x00, (byte) 0x80, (byte) 0x90, 0x00 });
	}
}
