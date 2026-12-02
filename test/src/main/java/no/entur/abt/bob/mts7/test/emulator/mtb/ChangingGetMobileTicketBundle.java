package no.entur.abt.bob.mts7.test.emulator.mtb;

import java.io.IOException;

import no.entur.abt.bob.mts7.test.emulator.CardCommandHandler;
import no.entur.abt.bob.mts7.test.emulator.GetMobileTicketBundle;

/**
 * Sabotage: the card returns one MTB the first time it is read, and another one after that.
 */

public class ChangingGetMobileTicketBundle implements GetMobileTicketBundle {

	private final CardCommandHandler first;
	private final CardCommandHandler later;

	private int reads;

	/**
	 * @param first what the card does the first time it is read
	 * @param later what it does after that
	 */

	public ChangingGetMobileTicketBundle(CardCommandHandler first, CardCommandHandler later) {
		this.first = first;
		this.later = later;
	}

	@Override
	public byte[] command(byte[] command) throws IOException {
		reads++;
		return current().command(command);
	}

	@Override
	public byte[] getResponse(byte[] command) throws IOException {
		return current().getResponse(command);
	}

	private CardCommandHandler current() {
		return reads <= 1 ? first : later;
	}
}
