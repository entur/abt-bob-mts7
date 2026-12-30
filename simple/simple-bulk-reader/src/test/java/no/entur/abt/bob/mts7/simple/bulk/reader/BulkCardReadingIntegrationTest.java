package no.entur.abt.bob.mts7.simple.bulk.reader;

import static no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter.hexStringToByteArray;
import static no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter.toHexString;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.core.RevokedCards;
import no.entur.abt.bob.mts7.core.VerifyKeyPairMts7CardFactory;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchange;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;
import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;
import no.entur.abt.bob.mts7.test.ExternalReaderCard;
import no.entur.abt.bob.mts7.test.ExternalReaderCardFactory;

/**
 * Read the card on a connected card reader in bulk, as over a transport where each message takes a while (see <code>docs/BULK_READ.md</code>), and then one
 * command at a time, for the same card, and compare:
 *
 * <pre>
 * mvn test -pl simple/simple-bulk-reader -am -Dtest=BulkCardReadingIntegrationTest -Dsurefire.failIfNoSpecifiedTests=false
 * </pre>
 *
 * The commands go to the card as they are, with the responses as the card sent them (see {@linkplain ExternalReaderCardFactory#createRecordingCard(long)}), so
 * that a GET RESPONSE is only sent if the message has one. The system property <code>mts7.bulk.messageDelay</code> is how many milliseconds each message takes
 * (default 0).
 * <p>
 * The test fails if a card with an MTB of up to 512 bytes is not read in one message. The card signs twice, once for each of the reads (the signature counter
 * goes up by two), or three times if the bulk read has to start over.
 */

public class BulkCardReadingIntegrationTest {

	private static final byte[] SELECT = hexStringToByteArray("00A4040006A0000007810100");

	private static String status(byte[] response) {
		return toHexString(response, response.length - 2, 2) + " (" + (response.length - 2) + " bytes)";
	}

	private static String toString(byte[] command) {
		return toHexString(command, 0, Math.min(command.length, 5)) + (command.length > 5 ? "..." : "");
	}

	private static String toString(List<Mts7BulkCommand> message) {
		List<String> commands = new ArrayList<>();
		for (Mts7BulkCommand command : message) {
			commands.add(toString(command.getCommand()) + (command.hasExpectedStatus() ? String.format(" (%04X)", command.getExpectedStatus()) : ""));
		}
		return String.join(", ", commands);
	}

	private static int countGetResponses(Mts7ApduExchanges exchanges) {
		int count = 0;
		for (Mts7ApduExchange exchange : exchanges.getExchanges()) {
			if ((exchange.getCommand()[1] & 0xFF) == 0xC0) {
				count++;
			}
		}
		return count;
	}

	private static List<String> toSortedHeaders(Mts7ApduExchanges exchanges) {
		List<String> headers = new ArrayList<>();
		for (Mts7ApduExchange exchange : exchanges.getExchanges()) {
			headers.add(toString(exchange.getCommand()));
		}
		Collections.sort(headers);
		return headers;
	}

	private static void delay(long milliseconds) {
		try {
			Thread.sleep(milliseconds);
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
		}
	}

	@Test
	public void testReadCardInBulkAndOneCommandAtATime() throws Exception {
		long messageDelay = Long.getLong("mts7.bulk.messageDelay", 0L);

		try (ExternalReaderCard externalReaderCard = new ExternalReaderCardFactory().createRecordingCard(300000)) {
			// the card, with what it is sent and what it answers
			Mts7Exchange card = command -> {
				byte[] response = externalReaderCard.transceive(command);
				System.out.println("      -> " + toString(command) + "  <- " + status(response));
				return response;
			};

			// as the platform does: the application is selected, and the response is there
			byte[] select = card.transceive(SELECT);

			int[] messages = new int[1];
			Mts7BulkExchange bulk = commands -> {
				messages[0]++;
				System.out.println("  message " + messages[0] + ": " + toString(commands));
				delay(messageDelay);
				List<byte[]> responses = new ArrayList<>();
				for (Mts7BulkCommand command : commands) {
					byte[] response = card.transceive(command.getCommand());
					responses.add(response);
					if (!command.isExpected(response)) {
						break;
					}
				}
				return responses;
			};

			System.out.println("bulk:");
			long start = System.currentTimeMillis();
			Mts7ApduExchanges bulkExchanges = new Mts7BulkApduExchangesFactory().createCardInBulk(bulk, select);
			long bulkMilliseconds = System.currentTimeMillis() - start;

			Mts7Card bulkCard = new VerifyKeyPairMts7CardFactory(RevokedCards.notChecked()).create(bulkExchanges);
			assertTrue(bulkCard.isVerifiedPrivateKeyPresent());
			if (countGetResponses(bulkExchanges) <= 1) {
				assertEquals(1, messages[0], "messages");
			}

			// the card returns its MTB once for each SELECT, so the application is selected again, as the platform does
			byte[] selectAgain = card.transceive(SELECT);

			System.out.println("one command at a time:");
			int[] commands = new int[1];
			Mts7Exchange oneAtATime = command -> {
				commands[0]++;
				delay(messageDelay);
				return card.transceive(command);
			};
			start = System.currentTimeMillis();
			Mts7ApduExchanges sequentialExchanges = new Mts7ApduExchangesFactory().createCard(oneAtATime, selectAgain);
			long sequentialMilliseconds = System.currentTimeMillis() - start;

			Mts7Card sequentialCard = new VerifyKeyPairMts7CardFactory(RevokedCards.notChecked()).create(sequentialExchanges);
			assertTrue(sequentialCard.isVerifiedPrivateKeyPresent());

			// the same exchanges, apart from their order, the challenge and the signature
			List<Mts7ApduExchange> exchanges = bulkExchanges.getExchanges();
			assertEquals(toSortedHeaders(sequentialExchanges), toSortedHeaders(bulkExchanges));

			System.out.println();
			System.out.println("bulk: " + messages[0] + " messages, " + bulkMilliseconds + " ms; one command at a time: " + commands[0] + " messages, "
					+ sequentialMilliseconds + " ms; each message takes " + messageDelay + " ms");
			System.out.println("exchanges: " + exchanges.size() + ", of which SELECT is not in the message");
			System.out.println("signature counter " + bulkCard.getSignatureCounter() + " and " + sequentialCard.getSignatureCounter());
		}
	}
}
