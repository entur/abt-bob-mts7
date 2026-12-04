package no.entur.abt.bob.mts7.emulator.mtb;

import java.io.IOException;

import no.entur.abt.bob.mts7.emulator.CardCommandHandler;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.emulator.GetMobileTicketBundle;
import no.entur.abt.bob.mts7.emulator.StatusWords;

/**
 * Sabotage: the card returns a part of its MTB as a valid card does, with response chaining, and then stops responding.
 */

public class LostInTheMiddleGetMobileTicketBundle implements GetMobileTicketBundle {

	private final CardCommandHandler valid;
	private final int lostAt;

	private int getResponses;

	/**
	 * @param valid  what the card does until it stops responding
	 * @param lostAt which GET RESPONSE the card first does not respond to, from one
	 */

	public LostInTheMiddleGetMobileTicketBundle(CardCommandHandler valid, int lostAt) {
		this.valid = valid;
		this.lostAt = lostAt;
	}

	@Override
	public byte[] command(byte[] command) throws IOException {
		getResponses = 0;
		return inTheMiddle(valid.command(command));
	}

	@Override
	public byte[] getResponse(byte[] command) throws IOException {
		if (++getResponses >= lostAt) {
			throw new IOException(EmulatedMts7Card.LOST_MESSAGE);
		}
		return inTheMiddle(valid.getResponse(command));
	}

	// the card is to stop responding before it has returned everything: if it has nothing more to return, it would be a valid card, which the test did
	// not ask for
	private byte[] inTheMiddle(byte[] response) {
		if (!StatusWords.isMore(response)) {
			throw new IllegalStateException("The card is to stop responding at GET RESPONSE " + lostAt + ", but it has returned everything after "
					+ getResponses + ": let it return less in each response, with a maximum response length, and without extended length");
		}
		return response;
	}
}
