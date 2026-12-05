package no.entur.abt.bob.mts7.emulator;

import java.io.IOException;

/**
 * What a card does when it gets one of the commands which a reader sends, and the GET RESPONSE commands which follow it. An {@linkplain EmulatedMts7Card} has a
 * handler for each command, which either does what a valid card does, or is a sabotage. See the interface of each command for its implementations:
 * {@linkplain SelectApplication}, {@linkplain GetApplicationRelatedData}, {@linkplain GetMobileTicketBundle} and {@linkplain InternalAuthenticate}.
 * <p>
 * A handler which needs something of the card, such as its key or its certificate, gets the {@linkplain EmulatedMts7CardResources} when it is created. A
 * handler belongs to one card, and may keep track of what it has been asked.
 */

public interface CardCommandHandler {

	/**
	 * @param command the command of the handler; the reader may send it again, for example with another length
	 * @return the response APDU
	 * @throws IOException if the card does not respond
	 */

	byte[] command(byte[] command) throws IOException;

	/**
	 * @param command a GET RESPONSE command which follows the command of the handler
	 * @return the response APDU
	 * @throws IOException if the card does not respond
	 */

	default byte[] getResponse(byte[] command) throws IOException {
		return StatusWords.INSTRUCTION_NOT_SUPPORTED;
	}
}
