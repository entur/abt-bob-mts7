package no.entur.abt.bob.mts7.test.emulator.mtb;

import no.entur.abt.bob.mts7.test.emulator.CardCommandHandler;
import no.entur.abt.bob.mts7.test.emulator.GetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.InPartsCommandHandler;

/**
 * Valid: the card returns its response in parts, using response chaining (61xx and GET RESPONSE).
 */

public class InPartsGetMobileTicketBundle extends InPartsCommandHandler implements GetMobileTicketBundle {

	/**
	 * @param handler    what the card does
	 * @param partLength the maximum number of bytes of data in each response
	 */

	public InPartsGetMobileTicketBundle(CardCommandHandler handler, int partLength) {
		super(handler, partLength);
	}
}
