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

public class Mts7BulkApduExchangesFactory extends Mts7ApduExchangesFactory {

	private static final int SUCCESS = 0x9000;

	/**
	 * @param random where the challenge of each read comes from. As for {@linkplain Mts7ApduExchangesFactory#Mts7ApduExchangesFactory(Random)}, this is to be a
	 *               {@linkplain SecureRandom}, or for tests only
	 */

	public Mts7BulkApduExchangesFactory(Random random) {
		super(random);
	}

	/**
	 * A factory which makes the challenge of each read with a new {@linkplain SecureRandom}.
	 */

	public Mts7BulkApduExchangesFactory() {
		this(new SecureRandom());
	}

	/**
	 * Read the card. The exchanges are in the order in which the commands were sent, without the GET RESPONSE if it was not needed.
	 *
	 * @param bulkExchange              the card
	 * @param selectApplicationResponse the response to select application, which has been sent. If it is null, or does not have the application-related data,
	 *                                  the card is read by {@linkplain Mts7ApduExchangesFactory}, with one command to a message
	 * @return the exchanges
	 * @throws IOException   if the card cannot be reached, or the transport does not answer, or answers with more responses than there are commands
	 * @throws Mts7Exception if the card cannot be read with one command to a message either (see
	 *                       {@linkplain Mts7ApduExchangesFactory#createCard(Mts7Exchange, byte[])})
	 */

	public Mts7ApduExchanges createCardInBulk(Mts7BulkExchange bulkExchange, byte[] selectApplicationResponse) throws IOException, Mts7Exception {
		return createCardInBulk(bulkExchange, selectApplicationResponse, createChallenge());
	}

	/**
	 * Read the card as {@linkplain #createCardInBulk(Mts7BulkExchange, byte[])}, but with a challenge which was made by someone else: a server which verifies
	 * the exchanges, and which does not rely on this reader for the challenge (see <code>docs/TRUST_CHAIN.md</code>).
	 *
	 * @param bulkExchange              the card
	 * @param selectApplicationResponse the response to select application, which has been sent, or null
	 * @param challenge                 the challenge for the card to sign, 32 bytes. The same one is used if the card is read again
	 * @return the exchanges
	 * @throws IOException              as for {@linkplain #createCardInBulk(Mts7BulkExchange, byte[])}
	 * @throws Mts7Exception            as for {@linkplain #createCardInBulk(Mts7BulkExchange, byte[])}
	 * @throws IllegalArgumentException if the challenge is not 32 bytes; nothing is then sent to the card
	 */

	public Mts7ApduExchanges createCardInBulk(Mts7BulkExchange bulkExchange, byte[] selectApplicationResponse, byte[] challenge)
			throws IOException, Mts7Exception {
		Mts7Exchange oneCommandToAMessage = command -> sendMessage(bulkExchange, new Mts7BulkCommand(command))[0];

		if (!isSelected(selectApplicationResponse)) {
			// nothing has been sent, so the read goes on from the response, if there is one
			return createCard(oneCommandToAMessage, selectApplicationResponse, challenge);
		}
		Mts7ApduExchanges exchanges = readInOneMessage(bulkExchange, selectApplicationResponse, challenge);
		if (exchanges != null) {
			return exchanges;
		}
		// it is not known what state the card is in, so start over with SELECT
		return createCard(oneCommandToAMessage, null, challenge);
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

	private static boolean isSelected(byte[] selectApplicationResponse) {
		return selectApplicationResponse != null && isSuccess(selectApplicationResponse) && hasApplicationRelatedData(selectApplicationResponse);
	}

	// the exchanges, or null if a response is not as expected
	private Mts7ApduExchanges readInOneMessage(Mts7BulkExchange bulkExchange, byte[] selectApplicationResponse, byte[] challenge) throws IOException {
		byte[] internalAuthenticate = createInternalAuthenticateCommand(challenge);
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
				.withExchange(internalAuthenticate, signature)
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
		return exchanges.build();
	}
}
