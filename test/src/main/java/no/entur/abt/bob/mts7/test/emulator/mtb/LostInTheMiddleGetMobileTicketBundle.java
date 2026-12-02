package no.entur.abt.bob.mts7.test.emulator.mtb;

import java.io.IOException;

import no.entur.abt.bob.mts7.test.emulator.CardCommandHandler;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.test.emulator.GetMobileTicketBundle;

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
		return valid.command(command);
	}

	@Override
	public byte[] getResponse(byte[] command) throws IOException {
		if (++getResponses >= lostAt) {
			throw new IOException(EmulatedMts7Card.LOST_MESSAGE);
		}
		return valid.getResponse(command);
	}
}
