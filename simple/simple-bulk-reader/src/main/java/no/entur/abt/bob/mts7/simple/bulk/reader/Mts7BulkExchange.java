package no.entur.abt.bob.mts7.simple.bulk.reader;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;

/**
 * Sends commands to a card in bulk: a message with several commands, for a transport where each message takes a while (such as MQTT, to a card reader which is
 * not where this code runs), and where what the card does in between is cheap. Compare {@linkplain Mts7Exchange}, which sends one command at a time. See
 * {@linkplain Mts7BulkApduExchangesFactory}, and <code>docs/BULK_READ.md</code> for which commands go in a message.
 * <p>
 * The card reader sends the card the commands in the order they are in, as they are (no GET RESPONSE of its own, no change to the Le), each when the card has
 * responded to the one before it. A command can have an expected status (see {@linkplain Mts7BulkCommand}). If the card responds with another, the card reader
 * <b>stops</b>: it does not send the commands after that one.
 * <p>
 * Not every card reader can do that. One which cannot check a status sends all of the commands, and one which can may not return a response which is not as
 * expected. Both work, as {@linkplain Mts7BulkApduExchangesFactory} goes by the responses which it gets: if the card was sent a command too early, or a
 * response which is needed is not there, the card is read again. So a card reader which goes on after a response which is not as expected must return the
 * responses to the commands after it, as they say that those were sent.
 */

@FunctionalInterface
public interface Mts7BulkExchange {

	/**
	 * A bulk exchange which sends the commands to a card with an exchange, as a card reader which checks the expected status does: the reference for what a
	 * message means (see the interface comment).
	 *
	 * @param card the card, which says whether the reader supports extended length
	 * @return the bulk exchange
	 */

	static Mts7BulkExchange over(Mts7Exchange card) {
		return withExtendedLength(commands -> {
			List<byte[]> responses = new ArrayList<>(commands.size());
			for (Mts7BulkCommand command : commands) {
				byte[] response = card.transceive(command.getCommand());
				responses.add(response);
				if (!command.isExpected(response)) {
					// the commands after this one are not to be sent
					break;
				}
			}
			return responses;
		}, card.isExtendedLengthSupported());
	}

	/**
	 * A bulk exchange which sends the messages with another exchange, and says whether extended length is supported: for one which is a lambda or a method
	 * reference (see {@linkplain Mts7Exchange#withExtendedLength(Mts7Exchange, boolean)}).
	 *
	 * @param exchange       sends the messages
	 * @param extendedLength whether the reader supports extended length (see {@linkplain #isExtendedLengthSupported()})
	 * @return the bulk exchange
	 */

	static Mts7BulkExchange withExtendedLength(Mts7BulkExchange exchange, boolean extendedLength) {
		return new Mts7BulkExchange() {

			@Override
			public List<byte[]> transceive(List<Mts7BulkCommand> commands) throws IOException {
				return exchange.transceive(commands);
			}

			@Override
			public boolean isExtendedLengthSupported() {
				return extendedLength;
			}
		};
	}

	/**
	 * Send a message to the card: one round trip to the card reader.
	 *
	 * @param commands the commands, at least one, in the order in which they are to be sent, each with the status which is expected of it, if the commands
	 *                 after it are only to be sent then
	 * @return the responses, each at the place of its command, as the card sent it, with its status word, also if that is not the expected one. It is
	 *         <code>null</code> for a command which was not sent, or whose response the card reader does not return. The list can also end where the rest of
	 *         them would be null
	 * @throws IOException if the card cannot be reached, or the message could not be sent or answered
	 */

	List<byte[]> transceive(List<Mts7BulkCommand> commands) throws IOException;

	/**
	 * Whether the reader supports extended length (see {@linkplain Mts7Exchange#isExtendedLengthSupported()}).
	 *
	 * @return true if the reader supports extended length; by default false
	 */

	default boolean isExtendedLengthSupported() {
		return false;
	}
}
