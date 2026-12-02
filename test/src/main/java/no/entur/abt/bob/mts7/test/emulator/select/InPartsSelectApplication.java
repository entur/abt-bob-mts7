package no.entur.abt.bob.mts7.test.emulator.select;

import no.entur.abt.bob.mts7.test.emulator.CardCommandHandler;
import no.entur.abt.bob.mts7.test.emulator.SelectApplication;
import no.entur.abt.bob.mts7.test.emulator.InPartsCommandHandler;

/**
 * Valid: the card returns its response in parts, using response chaining (61xx and GET RESPONSE).
 */

public class InPartsSelectApplication extends InPartsCommandHandler implements SelectApplication {

	/**
	 * @param handler    what the card does
	 * @param partLength the maximum number of bytes of data in each response
	 */

	public InPartsSelectApplication(CardCommandHandler handler, int partLength) {
		super(handler, partLength);
	}
}
