package no.entur.abt.bob.mts7.test.emulator.data;

import no.entur.abt.bob.mts7.test.emulator.GetApplicationRelatedData;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;

/**
 * Sabotage: the card answers the command, and every GET RESPONSE after it, with that there is more, for as long as the reader asks: with nothing else, or
 * with some data each time.
 */

public class EndlessGetApplicationRelatedData extends ScriptedCommandHandler implements GetApplicationRelatedData {

	public EndlessGetApplicationRelatedData() {
		this(0);
	}

	/**
	 * @param dataLength the number of bytes of data (zeroes) which the card returns each time
	 */

	public EndlessGetApplicationRelatedData(int dataLength) {
		super(null, responses(StatusWords.append(new byte[dataLength], StatusWords.more(0))),
				responses(StatusWords.append(new byte[dataLength], StatusWords.more(0))));
	}
}
