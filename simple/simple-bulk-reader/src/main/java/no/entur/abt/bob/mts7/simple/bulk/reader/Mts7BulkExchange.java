package no.entur.abt.bob.mts7.simple.bulk.reader;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;

/**
 * Sends commands to a card in bulk: a message with several commands, for a transport where each message takes a while (such as MQTT, from a reader which is
 * not where the card is), and where what the card does in between is cheap. Compare {@linkplain Mts7Exchange}, which sends one command at a time. See
 * {@linkplain Mts7BulkApduExchangesFactory}, and <code>docs/BULK_READ.md</code> for which commands go in a message.
 * <p>
 * What the side which holds the card does with a message, which is what an implementation of this interface asks for, is this:
 * <ol>
 * <li>Send the commands to the card in the order they are in, each when the card has responded to the one before it, as they are (no GET RESPONSE of its own,
 * no change to the Le).</li>
 * <li>After each response, if the instruction has patterns of accepted status words (see {@linkplain Mts7BulkInstruction#isAccepted(byte[])}) and the
 * status word of the response matches none of them, <b>stop</b>: do not send the instructions after it. An instruction without patterns never stops.</li>
 * <li>Answer with the responses to the commands which were sent, in order, each as the card sent it (with the status word). The last is the one which
 * stopped the message, if one did. So there is at least one response, and no more than there are instructions.</li>
 * </ol>
 * If the card cannot be reached, or the message cannot be delivered, it is an {@linkplain IOException}, and there is no answer.
 * <p>
 * The patterns are a safeguard, and a way to save time: a reader which gets a message answered with fewer responses than it sent instructions in sends the
 * rest in the next, if it is still to be sent. A transport which cannot stop at a status word and sends all of the commands is not wrong, but it may send a
 * command which was not to be sent, and the reader then has to read the card again.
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
			public List<byte[]> transceive(List<Mts7BulkInstruction> instructions) throws IOException {
				List<byte[]> responses = new ArrayList<>(instructions.size());
				for (Mts7BulkInstruction instruction : instructions) {
					byte[] response = card.transceive(instruction.getCommand());
					responses.add(response);
					if (!instruction.isAccepted(response)) {
						break;
					}
				}
				return responses;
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
			public List<byte[]> transceive(List<Mts7BulkInstruction> instructions) throws IOException {
				return exchange.transceive(instructions);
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
	 * @param instructions the commands to send, at least one
	 * @return the responses as the card sent them, with their status words, to as many of the commands as were sent (see the interface comment)
	 * @throws IOException if the card cannot be reached, or the message could not be sent or answered
	 */

	List<byte[]> transceive(List<Mts7BulkInstruction> instructions) throws IOException;

	/**
	 * Whether the reader supports extended length (see {@linkplain Mts7Exchange#isExtendedLengthSupported()}).
	 *
	 * @return true if the reader supports extended length; by default false
	 */

	default boolean isExtendedLengthSupported() {
		return false;
	}
}
