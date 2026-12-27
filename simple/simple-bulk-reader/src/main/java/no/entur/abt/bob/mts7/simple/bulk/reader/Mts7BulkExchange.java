package no.entur.abt.bob.mts7.simple.bulk.reader;

import java.io.IOException;
import java.util.List;

import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;

/**
 * Sends several commands to a card in one message, for a transport where each message takes a while, such as MQTT to a card reader. Compare
 * {@linkplain Mts7Exchange}, which sends one command at a time.
 */

@FunctionalInterface
public interface Mts7BulkExchange {

	/**
	 * Send a message to the card reader, which sends the card all of the commands, in order and as they are, whatever the card responds to them.
	 *
	 * @param commands the commands, at least one
	 * @return the responses as the card sent them, with the status word, each at the place of its command. A response which the card reader does not have is
	 *         <code>null</code>, or left out at the end of the list
	 * @throws IOException if the card cannot be reached, or the message could not be sent or answered
	 */

	List<byte[]> transceive(List<byte[]> commands) throws IOException;

}
