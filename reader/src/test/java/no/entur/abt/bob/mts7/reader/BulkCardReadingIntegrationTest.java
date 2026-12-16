package no.entur.abt.bob.mts7.reader;

import static no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter.hexStringToByteArray;
import static no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter.toHexString;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.SecureRandom;
import java.util.List;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.core.VerifyKeyPairMts7CardFactory;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchange;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;
import no.entur.abt.bob.mts7.simple.reader.Mts7BulkApduExchangesFactory;
import no.entur.abt.bob.mts7.simple.reader.Mts7BulkInternalAuthenticateFirstApduExchangesFactory;
import no.entur.abt.bob.mts7.simple.reader.Mts7BulkExchange;
import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;
import no.entur.abt.bob.mts7.test.ExternalReaderCard;
import no.entur.abt.bob.mts7.test.ExternalReaderCardFactory;

/**
 * Read the card on a connected card reader in bulk, as over a transport where each message takes a while (see <code>docs/BULK_READ.md</code>), and then one
 * command at a time, for the same card, and compare:
 *
 * <pre>
 * mvn test -pl reader -Dtest=BulkCardReadingIntegrationTest -Dmts7.bulk.messageDelay=100
 * mvn test -pl reader -Dtest=BulkCardReadingIntegrationTest -Dmts7.bulk.internalAuthenticateFirst=true
 * </pre>
 *
 * The commands go to the card as they are, with the responses as the card sent them (see {@linkplain ExternalReaderCardFactory#createRecordingCard(long)}),
 * so that a speculative GET RESPONSE is seen for what it is. The system property <code>mts7.bulk.messageDelay</code> is how many milliseconds each message
 * takes (default 0). With <code>mts7.bulk.internalAuthenticateFirst=true</code> the bulk read is that of
 * {@linkplain Mts7BulkInternalAuthenticateFirstApduExchangesFactory}, which sends INTERNAL AUTHENTICATE before the MTB and assumes that the card returns its
 * MTB after it has signed: the test fails on the number of messages if it does not, and the card is read the other way. The card signs twice (the signature
 * counter goes up by two), or by three if it is.
 */

public class BulkCardReadingIntegrationTest {

	private static final byte[] SELECT = hexStringToByteArray("00A4040006A0000007810100");

	private static String status(byte[] response) {
		return toHexString(response, response.length - 2, 2) + " (" + (response.length - 2) + " bytes)";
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
		boolean internalAuthenticateFirst = Boolean.getBoolean("mts7.bulk.internalAuthenticateFirst");

		try (ExternalReaderCard externalReaderCard = new ExternalReaderCardFactory().createRecordingCard(300000)) {
			// the card, with what it is sent and what it answers
			Mts7Exchange card = command -> {
				byte[] response = externalReaderCard.transceive(command);
				System.out.println("      -> " + toHexString(command, 0, Math.min(command.length, 5)) + (command.length > 5 ? "..." : "") + "  <- " + status(response));
				return response;
			};

			// as the platform does: the application is selected, and the response is there
			byte[] select = card.transceive(SELECT);

			int[] messages = new int[1];
			Mts7BulkExchange bulk = instructions -> {
				messages[0]++;
				System.out.println("  message " + messages[0] + ": " + instructions.size() + " commands");
				delay(messageDelay);
				return Mts7BulkExchange.over(card).transceive(instructions);
			};

			System.out.println("bulk" + (internalAuthenticateFirst ? ", with INTERNAL AUTHENTICATE first" : "") + ":");
			long start = System.currentTimeMillis();
			Mts7BulkApduExchangesFactory factory = internalAuthenticateFirst ? new Mts7BulkInternalAuthenticateFirstApduExchangesFactory(new SecureRandom())
					: new Mts7BulkApduExchangesFactory(new SecureRandom());
			Mts7ApduExchanges bulkExchanges = factory.createCard(bulk, select);
			long bulkMilliseconds = System.currentTimeMillis() - start;

			Mts7Card bulkCard = new VerifyKeyPairMts7CardFactory().create(bulkExchanges);
			assertTrue(bulkCard.isVerifiedPrivateKeyPresent());
			assertEquals(1, messages[0], "messages");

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

			Mts7Card sequentialCard = new VerifyKeyPairMts7CardFactory().create(sequentialExchanges);
			assertTrue(sequentialCard.isVerifiedPrivateKeyPresent());

			// the same exchanges, apart from the challenge and the signature
			assertEquals(sequentialExchanges.getExchanges().size(), bulkExchanges.getExchanges().size());
			List<Mts7ApduExchange> exchanges = bulkExchanges.getExchanges();
			for (int i = 0; i < exchanges.size() - 1; i++) {
				assertEquals(toHexString(sequentialExchanges.getExchanges().get(i).getCommand()), toHexString(exchanges.get(i).getCommand()), "command " + i);
			}

			System.out.println();
			System.out.println("bulk: " + messages[0] + " message, " + bulkMilliseconds + " ms; one command at a time: " + commands[0] + " messages, "
					+ sequentialMilliseconds + " ms; each message takes " + messageDelay + " ms");
			System.out.println("exchanges: " + exchanges.size() + " (SELECT, then " + (exchanges.size() - 1) + " which are not speculative)");
			System.out.println("signature counter " + bulkCard.getSignatureCounter() + " and " + sequentialCard.getSignatureCounter());
		}
	}
}
