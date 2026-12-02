package no.entur.abt.bob.mts7.test.emulator.select;

import no.entur.abt.bob.mts7.test.emulator.SelectApplication;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;

/**
 * Sabotage: the card returns application-related data without an application identifier, which nothing it does afterwards makes up for.
 */

public class WithoutApplicationIdentifierSelectApplication extends ScriptedCommandHandler implements SelectApplication {

	public WithoutApplicationIdentifierSelectApplication() {
		super(StatusWords.success(new byte[] { 0x6E, 0x03, (byte) 0x8A, 0x01, 0x00 }));
	}
}
