package no.entur.abt.bob.mts7.emulator.data;

import no.entur.abt.bob.mts7.emulator.CardCommandHandler;
import no.entur.abt.bob.mts7.emulator.GetApplicationRelatedData;
import no.entur.abt.bob.mts7.emulator.InPartsCommandHandler;

/**
 * Valid: the card returns its response in parts, using response chaining (61xx and GET RESPONSE).
 */

public class InPartsGetApplicationRelatedData extends InPartsCommandHandler implements GetApplicationRelatedData {

	/**
	 * @param handler    what the card does
	 * @param partLength the maximum number of bytes of data in each response
	 */

	public InPartsGetApplicationRelatedData(CardCommandHandler handler, int partLength) {
		super(handler, partLength);
	}

	/**
	 * @param handler    what the card does
	 * @param partLength the maximum number of bytes of data in each response
	 * @param leAssumed  whether the card returns a part of up to <code>partLength</code> bytes to a GET RESPONSE without Le, as for an Le of 00 (see
	 *                   {@linkplain no.entur.abt.bob.mts7.emulator.EmulatedMts7CardResources.Builder#withLeAssumed(boolean)})
	 */

	public InPartsGetApplicationRelatedData(CardCommandHandler handler, int partLength, boolean leAssumed) {
		super(handler, partLength, true, false, leAssumed);
	}
}
