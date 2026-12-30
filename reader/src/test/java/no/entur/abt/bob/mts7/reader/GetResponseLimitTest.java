package no.entur.abt.bob.mts7.reader;

import static no.entur.abt.bob.mts7.emulator.assertions.EmulatedMts7CardAssertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.security.SecureRandom;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.exception.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.core.RevokedCards;
import no.entur.abt.bob.mts7.reader.processor.Mts7Processor;
import no.entur.abt.bob.mts7.reader.processor.VerifyKeyPairMts7ProcessorFactory;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;

/**
 * How long the readers keep asking a card which says that there is more of its response (61xx): for a long response, which a card may have, but not for
 * ever. Both the plain reader and the reader which gives a processor what it reads.
 */

public class GetResponseLimitTest extends AbstractExecutorTest {

	private static EmulatedMts7CardIssuer issuer;

	@BeforeAll
	public static void createIssuer() {
		issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
	}

	@Test
	public void testCardWhichNeverStopsSayingThereIsMoreData() throws Exception {
		// three bytes of data, and that there is more, every time
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.endless(3))
				.build();

		UnexpectedCardResponseException e = assertThrows(UnexpectedCardResponseException.class, () -> card.read());

		// the reader gave up at a GET RESPONSE
		assertEquals(0xC0, e.getCommand()[1] & 0xFF);
		assertThat(card).hasStoppedTheReader();
	}

	@Test
	public void testCardWhichNeverStopsSayingThereIsMoreDataWithProcessor() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.endless(3))
				.build();
		Mts7Processor processor = new VerifyKeyPairMts7ProcessorFactory(executor, RevokedCards.notChecked()).create();

		UnexpectedCardResponseException e = assertThrows(UnexpectedCardResponseException.class,
				() -> new ProcessorMts7ApduExchangesFactory(new SecureRandom()).create(card, processor, null));

		assertEquals(0xC0, e.getCommand()[1] & 0xFF);
		assertThat(card).hasStoppedTheReader();
	}

	@Test
	public void testLongResponseIsAccepted() throws Exception {
		// The card returns its MTB three bytes at a time: a lot more parts than a real card needs, but a legitimate card all the same.
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.inParts(3))
				.build();
		int parts = (card.getResources().getMobileTicketBundle().length + 2) / 3;

		Mts7ApduExchanges exchanges = card.read();

		// select, the parts of the MTB (get next data, and get response for the rest), internal authenticate
		assertEquals(1 + parts + 1, exchanges.getExchanges().size());
	}

	@Test
	public void testLongResponseIsAcceptedWithProcessor() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.inParts(3))
				.build();
		int parts = (card.getResources().getMobileTicketBundle().length + 2) / 3;
		Mts7Processor processor = new VerifyKeyPairMts7ProcessorFactory(executor, RevokedCards.notChecked()).create();

		Mts7ApduExchanges exchanges = new ProcessorMts7ApduExchangesFactory(new SecureRandom()).create(card, processor, null);

		assertEquals(1 + parts + 1, exchanges.getExchanges().size());
	}

	@Test
	public void testSplitResponseIsAccepted() throws Exception {
		// the MTB in three parts
		EmulatedMts7Card forLength = EmulatedMts7Card.newBuilder(issuer).build();
		int partLength = (forLength.getResources().getMobileTicketBundle().length + 2) / 3;

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.inParts(partLength))
				.build();

		// select, get next data, two get responses, internal authenticate
		assertEquals(5, card.read().getExchanges().size());
	}

	@Test
	public void testSplitResponseIsAcceptedWithProcessor() throws Exception {
		EmulatedMts7Card forLength = EmulatedMts7Card.newBuilder(issuer).build();
		int partLength = (forLength.getResources().getMobileTicketBundle().length + 2) / 3;

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.inParts(partLength))
				.build();
		Mts7Processor processor = new VerifyKeyPairMts7ProcessorFactory(executor, RevokedCards.notChecked()).create();

		assertEquals(5, new ProcessorMts7ApduExchangesFactory(new SecureRandom()).create(card, processor, null).getExchanges().size());
	}
}
