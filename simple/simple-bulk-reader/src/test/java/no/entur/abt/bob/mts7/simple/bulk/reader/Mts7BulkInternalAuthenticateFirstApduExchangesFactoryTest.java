package no.entur.abt.bob.mts7.simple.bulk.reader;

import static no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter.hexStringToByteArray;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.exception.UnableToSelectApplicationException;
import no.entur.abt.bob.mts7.api.exception.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;
import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;

/**
 * Reads the cards which are known with INTERNAL AUTHENTICATE before the MTB, in as few messages as possible, and gets the exchanges which reading them one
 * command at a time gets. See <code>docs/BULK_READ.md</code>.
 */

public class Mts7BulkInternalAuthenticateFirstApduExchangesFactoryTest extends BulkTestSupport {

	private static Mts7BulkInternalAuthenticateFirstApduExchangesFactory factory(int speculativeGetResponses) {
		return new Mts7BulkInternalAuthenticateFirstApduExchangesFactory(new Random(3), speculativeGetResponses);
	}

	@Test
	public void testSameExchangesAsReadingOneCommandAtATime() throws Exception {
		// sent before the MTB, but the sequential factory asks for it last, and the exchanges are in the order in which it asks
		for (CardReader cardReader : CardReader.values()) {
			for (int speculativeGetResponses = 0; speculativeGetResponses <= 3; speculativeGetResponses++) {
				int getResponses = speculativeGetResponses;
				assertSameExchangesAsReadingOneCommandAtATime(cardReader, () -> factory(getResponses));
			}
		}
	}

	@Test
	public void testEachCardSeenSoFarIsReadInOneMessageByEachCardReader() throws Exception {
		List<EmulatedMts7Card.Builder> builders = Arrays.asList(samtrafiken(), fidesmo(), norwayPrototype1());
		List<List<String>> oneAtATime = Arrays.asList(MTB_IN_TWO_RESPONSES, MTB_IN_ONE_RESPONSE, MTB_IN_ONE_RESPONSE);

		for (CardReader cardReader : CardReader.values()) {
			for (int i = 0; i < builders.size(); i++) {
				String description = "card " + i + ", " + cardReader;
				EmulatedMts7Card card = builders.get(i).build();
				Messages messages = new Messages(cardReader.over(card));

				Mts7ApduExchanges exchanges = factory(1).createCard(messages, select(card));

				assertEquals(1, messages.messages.size(), description);
				// each is sent all of it, also the GET RESPONSE which it has nothing left for
				assertThat(names(card.getCommands())).as(description).containsExactly("SELECT", "INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE");
				// and the exchanges are in the order of reading it one command at a time, with INTERNAL AUTHENTICATE last
				assertThat(names(exchanges)).as(description).containsExactlyElementsOf(withSelect(oneAtATime.get(i)));
				assertVerified(exchanges);
			}
		}
	}

	@Test
	public void testTheMessage() throws Exception {
		EmulatedMts7Card card = fidesmo().build();
		Messages messages = new Messages(card);

		factory(1).createCard(messages, select(card));

		List<Mts7BulkCommand> message = messages.messages.get(0);
		assertEquals(3, message.size());
		// with the challenge of the read
		assertThat(message.get(0).getCommand()).startsWith(hexStringToByteArray("0088000020")).hasSize(5 + 32 + 1);
		assertThat(message.get(1).getCommand()).isEqualTo(hexStringToByteArray("00CC7F2100"));
		assertThat(message.get(2).getCommand()).isEqualTo(hexStringToByteArray("00C0000000"));
		// GET NEXT DATA cuts off a signature which is in parts, and nothing cuts off the MTB
		assertThat(messages.expected(0)).containsExactly(0x9000, null, null);
	}

	@Test
	public void testGoesAfterSelectApplicationAndTheApplicationRelatedData() throws Exception {
		EmulatedMts7Card notSelected = norwayPrototype1().build();
		Messages forSelect = new Messages(notSelected);
		Mts7ApduExchanges exchanges = factory(1).createCard(forSelect, null);

		assertEquals(1, forSelect.messages.size());
		assertThat(forSelect.names(0)).containsExactly("SELECT", "INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE");
		assertThat(forSelect.expected(0)).containsExactly(0x9000, 0x9000, null, null);
		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);

		// the select application response has no application-related data
		EmulatedMts7Card card = norwayPrototype1().withSelectApplication(select -> select.empty()).build();
		Messages forApplicationRelatedData = new Messages(card);
		exchanges = factory(1).createCard(forApplicationRelatedData, select(card));

		assertEquals(1, forApplicationRelatedData.messages.size());
		assertThat(forApplicationRelatedData.names(0)).containsExactly("GET DATA 6E", "INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE");
		assertThat(names(exchanges)).containsExactly("SELECT", "GET DATA 6E", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testMtbInMoreResponsesThanThereAreGetResponsesTakesAMessageForEachMore() throws Exception {
		// 100 bytes of the MTB, 100 and 42: the card has been asked to sign already, so nothing cuts off what it has left to return, whatever the card reader
		// does
		for (CardReader cardReader : CardReader.values()) {
			for (int speculativeGetResponses = 0; speculativeGetResponses <= 2; speculativeGetResponses++) {
				EmulatedMts7Card card = norwayPrototype1().withGetMobileTicketBundle(bundle -> bundle.inParts(100)).build();
				Messages messages = new Messages(cardReader.over(card));

				Mts7ApduExchanges exchanges = factory(speculativeGetResponses).createCard(messages, select(card));

				assertEquals(3 - speculativeGetResponses, messages.messages.size());
				for (int i = 1; i < messages.messages.size(); i++) {
					assertThat(messages.names(i)).containsExactly("GET RESPONSE");
				}
				assertThat(names(card.getCommands())).containsExactly("SELECT", "INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE", "GET RESPONSE");
				assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA", "GET RESPONSE", "GET RESPONSE", "INTERNAL AUTHENTICATE");
				assertVerified(exchanges);
			}
		}
	}

	@Test
	public void testCardWhichAsksForTheExactLe() throws Exception {
		// without a GET RESPONSE in the message, what is left is GET NEXT DATA with the Le which the card asked for, and INTERNAL AUTHENTICATE is not sent
		// again
		EmulatedMts7Card card = norwayPrototype1().build();
		Messages messages = new Messages(Mts7BulkExchange.over(askingForTheExactLe(card)));

		Mts7ApduExchanges exchanges = factory(0).createCard(messages, select(card));

		assertEquals(2, messages.messages.size());
		assertThat(messages.names(1)).containsExactly("GET NEXT DATA");
		assertThat(messages.messages.get(1).get(0).getCommand()).isEqualTo(hexStringToByteArray("00CC7F21F2"));
		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);

		// with one, the card has been sent it when the factory asks for GET NEXT DATA again, which comes before it, so the card is read again
		card = norwayPrototype1().build();
		messages = new Messages(Mts7BulkExchange.over(askingForTheExactLe(card)));

		exchanges = factory(1).createCard(messages, select(card));

		// the message, and each of the commands of the second read
		assertEquals(1 + 3, messages.messages.size());
		assertVerified(exchanges);
	}

	/** A card which does not return its MTB after it has signed: GET NEXT DATA is answered with 6A 88 until the application is selected again. */

	private static Mts7Exchange notReturningTheMtbAfterSigning(EmulatedMts7Card card) {
		boolean[] signed = new boolean[1];
		return command -> {
			int ins = command[1] & 0xFF;
			if (ins == 0xCC && signed[0]) {
				return new byte[] { 0x6A, (byte) 0x88 };
			}
			byte[] response = card.transceive(command);
			if (ins == 0xA4) {
				signed[0] = false;
			} else if (ins == 0x88) {
				signed[0] = true;
			}
			return response;
		};
	}

	@Test
	public void testCardWhichDoesNotReturnItsMtbAfterSigningIsReadTheOtherWay() throws Exception {
		EmulatedMts7Card pristine = norwayPrototype1().build();
		EmulatedMts7Card card = pristine.copy();
		EmulatedMts7Card forOneAtATime = pristine.copy();
		Mts7Exchange refusing = notReturningTheMtbAfterSigning(card);
		Messages messages = new Messages(Mts7BulkExchange.over(refusing));

		byte[] select = refusing.transceive(SELECT);
		Mts7ApduExchanges exchanges = factory(0).createCard(messages, select);
		Mts7ApduExchanges oneAtATime = new Mts7ApduExchangesFactory(new Random(3)).createCard(forOneAtATime, null);

		// GET NEXT DATA is rejected, and the card is read from SELECT, one command to a message, with INTERNAL AUTHENTICATE last
		assertEquals(1 + 3, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("INTERNAL AUTHENTICATE", "GET NEXT DATA");
		assertThat(names(card.getCommands())).containsExactly("SELECT", "INTERNAL AUTHENTICATE", "SELECT", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertThat(names(exchanges)).containsExactlyElementsOf(names(oneAtATime));
		assertVerified(exchanges);
	}

	@Test
	public void testCardWhichNeverReturnsItsMtbIsBlamedAsWhenReadOneCommandAtATime() throws Exception {
		EmulatedMts7Card pristine = norwayPrototype1().build();
		EmulatedMts7Card card = pristine.copy();
		EmulatedMts7Card forOneAtATime = pristine.copy();
		Mts7Exchange noMtb = command -> (command[1] & 0xFF) == 0xCC ? new byte[] { 0x6A, (byte) 0x88 } : card.transceive(command);
		Mts7Exchange noMtbOneAtATime = command -> (command[1] & 0xFF) == 0xCC ? new byte[] { 0x6A, (byte) 0x88 } : forOneAtATime.transceive(command);

		UnexpectedCardResponseException bulk = assertThrows(UnexpectedCardResponseException.class,
				() -> factory(0).createCard(Mts7BulkExchange.over(noMtb), noMtb.transceive(SELECT)));
		UnexpectedCardResponseException oneAtATime = assertThrows(UnexpectedCardResponseException.class,
				() -> new Mts7ApduExchangesFactory(new Random(3)).createCard(noMtbOneAtATime, null));

		assertArrayEquals(oneAtATime.getCommand(), bulk.getCommand());
		assertArrayEquals(oneAtATime.getResponse(), bulk.getResponse());
		// the one which was thrown first is not lost
		assertEquals(1, bulk.getSuppressed().length);
		assertThat(bulk.getSuppressed()[0]).isInstanceOf(UnexpectedCardResponseException.class);
		// and the card was asked to sign before it was known that it returns the MTB, which it does not
		assertThat(names(card.getCommands())).containsExactly("SELECT", "INTERNAL AUTHENTICATE", "SELECT");
	}

	@Test
	public void testFailureBeforeInternalAuthenticateIsNotReadAgain() throws Exception {
		// SELECT is not answered with success: the card reader stops, and INTERNAL AUTHENTICATE was not sent, so there is nothing to be read the other way
		List<byte[]> commands = new ArrayList<>();
		Mts7Exchange notFound = command -> {
			commands.add(command);
			return new byte[] { 0x6A, (byte) 0x82 };
		};
		Messages messages = new Messages(Mts7BulkExchange.over(notFound));

		assertThrows(UnableToSelectApplicationException.class, () -> factory(1).createCard(messages, null));

		assertEquals(1, messages.messages.size());
		assertThat(names(commands)).containsExactly("SELECT");
	}

	@Test
	public void testSelectApplicationInManyPartsIsNotCutOffByInternalAuthenticate() throws Exception {
		// SELECT is in the message, and is answered in many parts: INTERNAL AUTHENTICATE is not sent until the card has returned all of the response
		EmulatedMts7Card card = norwayPrototype1().withSelectApplication(select -> select.inParts(10)).build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = factory(1).createCard(messages, null);

		assertThat(messages.names(messages.messages.size() - 1)).containsExactly("GET RESPONSE", "INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE");
		// not read again, and one signature
		assertThat(names(card.getCommands())).containsOnlyOnce("SELECT", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testCardWhichAsksForAnLeOf256InGetResponseDoesNotLoseAPartOfTheMtb() throws Exception {
		// 6C 00 to an extended Le: the factory sends that GET RESPONSE again with an Le of 256, which is that of every short one, and goes on with an
		// extended Le. A GET RESPONSE which has been sent, and which it does not ask for, is not to be left out if the card returned a part of its MTB to it.
		EmulatedMts7Card pristine = EmulatedMts7Card.newBuilder(issuer71)
				.withExtendedLengthInformation(1000, 1000)
				.withGetMobileTicketBundle(bundle -> bundle.inParts(60))
				.build();
		for (CardReader cardReader : CardReader.values()) {
			for (int speculativeGetResponses = 0; speculativeGetResponses <= 3; speculativeGetResponses++) {
				EmulatedMts7Card card = pristine.copy();
				Mts7Exchange asking = command -> name(command).equals("GET RESPONSE (extended)") ? new byte[] { 0x6C, 0x00 } : card.transceive(command);
				Mts7BulkExchange exchange = Mts7BulkExchange.withExtendedLength(cardReader.over(asking), true);

				assertVerified(factory(speculativeGetResponses).createCard(exchange, select(card)));
			}
		}
	}

	@Test
	public void testCardWhichRejectsAnExtendedLeForGetNextDataAndGetResponseIsNotReadAgain() throws Exception {
		// the message which is rejected, one for GET NEXT DATA, and one for each of the four responses which are left
		assertNotReadAgainIfAnExtendedLeIsRejectedForGetNextDataAndGetResponse(factory(0), 1 + 1 + 4);
	}

	@Test
	public void testNegativeNumberOfGetResponses() {
		assertThrows(IllegalArgumentException.class, () -> new Mts7BulkInternalAuthenticateFirstApduExchangesFactory(new Random(), -1));
	}
}
