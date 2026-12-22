package no.entur.abt.bob.mts7.simple.bulk.reader;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;

import no.entur.abt.bob.mts7.api.apdu.ResponseAPDU;
import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;

/**
 * Sends commands to a card in bulk: a message with several commands, for a transport where each message takes a while (such as MQTT, from a reader which is
 * not where the card is), and where what the card does in between is cheap. Compare {@linkplain Mts7Exchange}, which sends one command at a time. See
 * {@linkplain Mts7BulkApduExchangesFactory}, and <code>docs/BULK_READ.md</code> for which commands go in a message.
 * <p>
 * The side which holds the card sends it the commands in the order they are in, as they are (no GET RESPONSE of its own, no change to the Le), each when the
 * card has responded to the one before it. The first is always sent. Whether another is sent is up to the last response of the card, as it is when a card is
 * read one command at a time:
 * <ul>
 * <li>A GET RESPONSE (INS <code>C0</code>) asks for the rest of a response. It is sent if the card said that there is more (<code>61xx</code>), and is
 * otherwise <b>left out</b>.</li>
 * <li>Any other command is sent if the card has done what it was asked, and returned all of the response (<code>9000</code>). Otherwise the message
 * <b>ends</b>: neither that command nor those after it are sent.</li>
 * </ul>
 * It answers with one response for each command, as the card sent it (with the status word), or <code>null</code> for a command which was not sent. The reader
 * then sends what is still to be sent in the next message. If the card cannot be reached, or the message cannot be delivered, it is an
 * {@linkplain IOException}, and there is no answer.
 * <p>
 * A side which cannot hold a command back, and sends all of them, is not wrong, as the reader checks each response itself. But the card is then sent a GET
 * RESPONSE when it has nothing left to return, and if it is sent a command too early, the reader has to read it again. A side which can end the message at
 * the first response which is not success, but not leave out a command, does as it should if a GET RESPONSE is only ever the first command of a message, as
 * with zero in {@linkplain Mts7BulkApduExchangesFactory#Mts7BulkApduExchangesFactory(java.util.Random, int)}.
 */

@FunctionalInterface
public interface Mts7BulkExchange {

	/**
	 * A bulk exchange which sends the commands to a card with an exchange, as the side which holds the card does: the reference for what a message means (see
	 * the interface comment).
	 *
	 * @param card the card, which says whether the reader supports extended length
	 * @return the bulk exchange
	 */

	static Mts7BulkExchange over(Mts7Exchange card) {
		return new Mts7BulkExchange() {

			@Override
			public List<byte[]> transceive(List<byte[]> commands) throws IOException {
				// null for each command which is not sent
				byte[][] responses = new byte[commands.size()][];
				byte[] last = card.transceive(commands.get(0));
				responses[0] = last;
				for (int i = 1; i < responses.length; i++) {
					byte[] command = commands.get(i);
					if (isGetResponse(command)) {
						if (!isMore(last)) {
							// there is nothing left to return
							continue;
						}
					} else if (!isSuccess(last)) {
						break;
					}
					last = card.transceive(command);
					responses[i] = last;
				}
				return Arrays.asList(responses);
			}

			private boolean isGetResponse(byte[] command) {
				return (command[1] & 0xFF) == 0xC0;
			}

			private boolean isMore(byte[] response) {
				return response != null && response.length >= 2 && (response[response.length - 2] & 0xFF) == 0x61;
			}

			private boolean isSuccess(byte[] response) {
				return response != null && ResponseAPDU.isSuccess(response);
			}

			@Override
			public boolean isExtendedLengthSupported() {
				return card.isExtendedLengthSupported();
			}
		};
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
			public List<byte[]> transceive(List<byte[]> commands) throws IOException {
				return exchange.transceive(commands);
			}

			@Override
			public boolean isExtendedLengthSupported() {
				return extendedLength;
			}
		};
	}

	/**
	 * Send a message to the card: one round trip to the side which holds it.
	 *
	 * @param commands the command APDUs, at least one, in the order in which they are to be sent (see the interface comment for which of them are)
	 * @return a response for each of the commands, in the same order: as the card sent it, with its status word, or null if the command was not sent
	 * @throws IOException if the card cannot be reached, or the message could not be sent or answered
	 */

	List<byte[]> transceive(List<byte[]> commands) throws IOException;

	/**
	 * Whether the reader supports extended length (see {@linkplain Mts7Exchange#isExtendedLengthSupported()}).
	 *
	 * @return true if the reader supports extended length; by default false
	 */

	default boolean isExtendedLengthSupported() {
		return false;
	}
}
