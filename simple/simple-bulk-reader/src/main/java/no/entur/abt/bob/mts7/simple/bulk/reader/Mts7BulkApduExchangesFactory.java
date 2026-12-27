package no.entur.abt.bob.mts7.simple.bulk.reader;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;
import java.util.Random;

import no.entur.abt.bob.mts7.api.exception.Mts7Exception;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;
import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;
import no.entur.abt.bob.mts7.simple.reader.Mts7ReaderCommands;

/**
 * Reads a card like {@linkplain Mts7ApduExchangesFactory}, but optimistically, with all of the commands in one message: INTERNAL AUTHENTICATE, GET NEXT DATA
 * and one GET RESPONSE. That reads a card whose signature is in one response, and whose MTB is in one or two. The signature comes first, so that it does not
 * cut off what the card has left of its MTB. If the card does not return it, the card reader is to stop there.
 * <p>
 * If there is more of the MTB, it is retrieved with more GET RESPONSE commands, one to a message. If anything else is not as expected, the card is read again
 * by {@linkplain Mts7ApduExchangesFactory}, from SELECT and with one command to a message, which decides what is wrong with the card, if anything. The card may
 * then sign twice. See <code>docs/BULK_READ.md</code>.
 * <p>
 * Instances are thread safe (as long as the {@linkplain Random} is, which {@linkplain SecureRandom} is), so a single instance can be shared by all card
 * readers.
 */

public class Mts7BulkApduExchangesFactory {

	private static final int SUCCESS = 0x9000;

	private final SequentialFactory sequentialFactory;

	/**
	 * @param random where the challenge of each read comes from. As for {@linkplain Mts7ApduExchangesFactory#Mts7ApduExchangesFactory(Random)}, this is to be a
	 *               {@linkplain SecureRandom}, or for tests only
	 */

	public Mts7BulkApduExchangesFactory(Random random) {
		this.sequentialFactory = new SequentialFactory(random);
	}

	/**
	 * A factory which makes the challenge of each read with a new {@linkplain SecureRandom}.
	 */

	public Mts7BulkApduExchangesFactory() {
		this(new SecureRandom());
	}

	/**
	 * Read the card. The exchanges are in the order of {@linkplain Mts7ApduExchangesFactory}, with INTERNAL AUTHENTICATE last, and without the GET RESPONSE if
	 * it was not needed.
	 *
	 * @param bulkExchange              the card
	 * @param selectApplicationResponse the response to select application, which has been sent. If it is null, or does not have the application-related data,
	 *                                  the card is read by {@linkplain Mts7ApduExchangesFactory}, with one command to a message
	 * @return the exchanges
	 * @throws IOException   if the card cannot be reached, or the transport does not answer, or answers with more responses than there are commands
	 * @throws Mts7Exception if the card cannot be read with one command to a message either (see
	 *                       {@linkplain Mts7ApduExchangesFactory#createCard(Mts7Exchange, byte[])})
	 */

	public Mts7ApduExchanges createCard(Mts7BulkExchange bulkExchange, byte[] selectApplicationResponse) throws IOException, Mts7Exception {
		Mts7Exchange oneCommandToAMessage = command -> sendMessage(bulkExchange, new Mts7BulkCommand(command))[0];

		if (!SequentialFactory.isSelected(selectApplicationResponse)) {
			// nothing has been sent, so the read goes on from the response, if there is one
			return sequentialFactory.createCard(oneCommandToAMessage, selectApplicationResponse);
		}
		Mts7ApduExchanges exchanges = sequentialFactory.createCardInBulk(bulkExchange, selectApplicationResponse);
		if (exchanges != null) {
			return exchanges;
		}
		// it is not known what state the card is in, so start over with SELECT
		return sequentialFactory.createCard(oneCommandToAMessage, null);
	}

	// one message, with a response for each command, or null where there is none
	private static byte[][] sendMessage(Mts7BulkExchange bulkExchange, Mts7BulkCommand... commands) throws IOException {
		List<byte[]> responses = bulkExchange.transceive(Arrays.asList(commands));
		if (responses == null || responses.size() > commands.length) {
			throw new IOException("Expected at most " + commands.length + " responses, one for each command of the message, got "
					+ (responses == null ? "none" : String.valueOf(responses.size())));
		}
		return responses.toArray(new byte[commands.length][]);
	}

	// a subclass for the challenge and the status checks, which are protected
	private static final class SequentialFactory extends Mts7ApduExchangesFactory {

		private SequentialFactory(Random random) {
			super(random);
		}

		private static boolean isSelected(byte[] selectApplicationResponse) {
			return selectApplicationResponse != null && isSuccess(selectApplicationResponse) && hasApplicationRelatedData(selectApplicationResponse);
		}

		// the exchanges, or null if a response is not as expected
		private Mts7ApduExchanges createCardInBulk(Mts7BulkExchange bulkExchange, byte[] selectApplicationResponse) throws IOException {
			byte[] internalAuthenticate = createInternalAuthenticateCommand();
			byte[] getNextData = Mts7ReaderCommands.getNextData(false);
			byte[] getResponse = Mts7ReaderCommands.getResponse(false);

			// GET NEXT DATA has no expected status, as GET RESPONSE is for when there is more of the MTB (61xx, with how much that is, which is not known)
			byte[][] responses = sendMessage(bulkExchange, new Mts7BulkCommand(internalAuthenticate, SUCCESS), new Mts7BulkCommand(getNextData),
					new Mts7BulkCommand(getResponse));
			byte[] signature = responses[0];
			byte[] mtb = responses[1];
			byte[] next = responses[2];
			if (signature == null || !isSuccess(signature)) {
				// also if there is more of the signature (61xx), which GET NEXT DATA has cut off if the card reader did not stop
				return null;
			}

			Mts7ApduExchanges.Builder exchanges = Mts7ApduExchanges.newBuilder()
					.withExchange(Mts7ReaderCommands.selectApplication(), selectApplicationResponse)
					.withExchange(getNextData, mtb);

			for (int i = 0; mtb != null && isContinue(mtb); i++) {
				if (i == MAX_GET_RESPONSE_COMMANDS) {
					return null;
				}
				// the first GET RESPONSE was in the message
				mtb = i == 0 ? next : sendMessage(bulkExchange, new Mts7BulkCommand(getResponse))[0];
				exchanges.withExchange(getResponse, mtb);
			}
			if (mtb == null || !isSuccess(mtb)) {
				return null;
			}
			return exchanges.withExchange(internalAuthenticate, signature).build();
		}
	}
}
