package no.entur.abt.bob.mts7.test.emulator.select;

import no.entur.abt.bob.mts7.test.emulator.SelectApplication;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;

/**
 * Valid: the card returns nothing but that the application was selected, which MTS7 section 4.1.1 allows, so that the reader must ask for the
 * application-related data with GET DATA.
 */

public class EmptySelectApplication extends ScriptedCommandHandler implements SelectApplication {

	public EmptySelectApplication() {
		super(StatusWords.SUCCESS);
	}
}
