package no.entur.abt.bob.mts7.emulator.mtb;

import no.entur.abt.bob.mts7.emulator.CardCommandHandler;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardResources;
import no.entur.abt.bob.mts7.emulator.GetMobileTicketBundle;
import no.entur.abt.bob.mts7.emulator.InPartsCommandHandler;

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

	/**
	 * @param handler    what the card does
	 * @param partLength the maximum number of bytes of data in each response
	 * @param resources  whether the card says how many bytes are left after a part (61xx), or answers 61 00 (see
	 *                   {@linkplain EmulatedMts7CardResources.Builder#withRemainingLength(boolean)}), and whether it ignores the Le of GET RESPONSE (see
	 *                   {@linkplain EmulatedMts7CardResources.Builder#withLeIgnored(boolean)}), or assumes an Le of 00 for a GET RESPONSE which has none (see
	 *                   {@linkplain EmulatedMts7CardResources.Builder#withLeAssumed(boolean)})
	 */

	public InPartsGetMobileTicketBundle(CardCommandHandler handler, int partLength, EmulatedMts7CardResources resources) {
		super(handler, partLength, resources.isRemainingLength(), resources.isLeIgnored(), resources.isLeAssumed());
	}
}
