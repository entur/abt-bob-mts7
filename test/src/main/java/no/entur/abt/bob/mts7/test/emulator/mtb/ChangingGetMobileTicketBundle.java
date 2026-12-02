package no.entur.abt.bob.mts7.test.emulator.mtb;

import java.io.IOException;

import no.entur.abt.bob.mts7.test.emulator.CardCommandHandler;
import no.entur.abt.bob.mts7.test.emulator.GetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;

/**
 * Sabotage: the card returns one MTB the first time it is read, and another one after that. A command which the card did not execute, as it rejected its
 * length (6700) or asked for another Le (6Cxx), and which the reader therefore sends again, is of the same read.
 */

public class ChangingGetMobileTicketBundle implements GetMobileTicketBundle {

	private final CardCommandHandler first;
	private final CardCommandHandler later;

	private int reads;
	// whether the last command was not executed: the card rejected its length, or asked for another Le, so the reader sends it again
	private boolean rejected;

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
		if (!rejected) {
			// a command which is sent again with another length is of the same read
			reads++;
		}
		byte[] response = current().command(command);
		rejected = StatusWords.isWrongLength(response) || StatusWords.isWrongLe(response);
		return response;
	}

	@Override
	public byte[] getResponse(byte[] command) throws IOException {
		return current().getResponse(command);
	}

	private CardCommandHandler current() {
		return reads <= 1 ? first : later;
	}
}
