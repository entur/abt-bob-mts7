package no.entur.abt.bob.mts7.simple.bulk.reader;

import static no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter.hexStringToByteArray;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Random;
import java.util.function.Supplier;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.exception.Mts7Exception;
import no.entur.abt.bob.mts7.api.exception.UnableToSelectApplicationException;
import no.entur.abt.bob.mts7.api.exception.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;
import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;
import no.entur.abt.bob.mts7.simple.reader.Mts7ReaderCommands;

/**
 * Reads the cards which are known, in as few messages as possible, and gets the exchanges which reading them one command at a time gets. See
 * <code>docs/BULK_READ.md</code>.
 */

public class Mts7BulkApduExchangesFactoryTest extends BulkTestSupport {

	@Test
	public void testEachCardSeenSoFarIsReadInOneMessage() throws Exception {
		List<EmulatedMts7Card.Builder> builders = Arrays.asList(samtrafiken(), fidesmo(), norwayPrototype1());
		List<List<String>> oneAtATime = Arrays.asList(MTB_IN_TWO_RESPONSES, MTB_IN_ONE_RESPONSE, MTB_IN_ONE_RESPONSE);

		for (int i = 0; i < builders.size(); i++) {
			EmulatedMts7Card card = builders.get(i).build();
			Messages messages = new Messages(card);

			Mts7ApduExchanges exchanges = read(card, messages);

			assertEquals(1, messages.messages.size(), "messages for card " + i);
			// the message has a GET RESPONSE for every card, and the card was sent it
			assertThat(messages.names(0)).as("card " + i).containsExactly("GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
			assertThat(names(card.getCommands())).as("card " + i).containsExactly("SELECT", "GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
			// and the exchanges have what a card is asked for if it is read one command at a time, which is what it takes messages to read it then
			assertThat(names(exchanges)).as("card " + i).containsExactlyElementsOf(withSelect(oneAtATime.get(i)));
			assertVerified(exchanges);
		}
	}

	@Test
	public void testCardsWhichAnswerAsTheRealOnesWhenNothingIsLeftAreReadInOneMessage() throws Exception {
		for (int speculativeGetResponses = 1; speculativeGetResponses <= 2; speculativeGetResponses++) {
			assertReadInOneMessage(fidesmo().build(), "6D00", speculativeGetResponses);
			assertReadInOneMessage(norwayPrototype1().build(), "6883", speculativeGetResponses);
		}
	}

	private static void assertReadInOneMessage(EmulatedMts7Card card, String nothingLeft, int speculativeGetResponses) throws Exception {
		Messages messages = new Messages(answeringNothingLeftWith(nothingLeft, card));

		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3), speculativeGetResponses).createCard(messages, select(card));

		assertEquals(1, messages.messages.size(), nothingLeft + " to " + speculativeGetResponses + " GET RESPONSE");
		// the card was sent all of them, and had nothing left for any of them
		assertEquals(speculativeGetResponses, names(card.getCommands()).stream().filter("GET RESPONSE"::equals).count());
		assertThat(names(exchanges)).containsExactlyElementsOf(withSelect(MTB_IN_ONE_RESPONSE));
		assertVerified(exchanges);
	}

	@Test
	public void testTheMessageOfTheCardsSeenSoFar() throws Exception {
		EmulatedMts7Card card = fidesmo().build();
		Messages messages = new Messages(card);

		read(card, messages);

		List<Mts7BulkInstruction> message = messages.messages.get(0);
		assertEquals(3, message.size());
		assertEquals(Mts7BulkInstruction.of(hexStringToByteArray("00CC7F2100"), "9000", "61XX"), message.get(0));
		assertEquals(Mts7BulkInstruction.of(hexStringToByteArray("00C0000000"), "9000", "6883", "6D00", "6F00"), message.get(1));
		// the challenge of the read, and no check of the status word: it is the last
		assertThat(message.get(2).getCommand()).startsWith(hexStringToByteArray("0088000020")).hasSize(5 + 32 + 1);
		assertThat(message.get(2).getAccept()).isEmpty();
	}

	@Test
	public void testSameExchangesAsReadingOneCommandAtATime() throws Exception {
		assertSameExchangesAsReadingOneCommandAtATime(() -> new Mts7BulkApduExchangesFactory(new Random(3)));
	}

	@Test
	public void testSelectApplicationIsNotSentAgain() throws Exception {
		EmulatedMts7Card card = norwayPrototype1().build();

		read(card, new Messages(card));

		assertEquals(1, names(card.getCommands()).stream().filter("SELECT"::equals).count());
	}

	@Test
	public void testSelectApplicationIsInTheMessageIfItHasNotBeenSent() throws Exception {
		EmulatedMts7Card card = norwayPrototype1().build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3)).createCard(messages, null);

		assertEquals(1, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("SELECT", "GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testApplicationRelatedDataIsInTheMessageIfTheSelectApplicationResponseHasNone() throws Exception {
		EmulatedMts7Card card = norwayPrototype1().withSelectApplication(select -> select.empty()).build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = read(card, messages);

		assertEquals(1, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("GET DATA 6E", "GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertThat(names(exchanges)).containsExactly("SELECT", "GET DATA 6E", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testSelectApplicationInTheMessageWithoutApplicationRelatedDataReadsTheCardAgain() throws Exception {
		// not solved: what comes after SELECT is planned before its response is known, for one with the application-related data, as those of the cards seen so
		// far. The card has signed when the factory asks for GET DATA, so it is read again from SELECT, and signs twice.
		EmulatedMts7Card card = fidesmo().withSelectApplication(select -> select.empty()).build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3)).createCard(messages, null);

		// the message, and one for each command
		assertEquals(1 + 4, messages.messages.size());
		assertThat(names(exchanges)).containsExactly("SELECT", "GET DATA 6E", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertEquals(2, names(card.getCommands()).stream().filter("INTERNAL AUTHENTICATE"::equals).count());
		assertVerified(exchanges);
	}

	@Test
	public void testBiggerMtbsAreReadWithOneSignature() throws Exception {
		// bigger than those of the cards seen so far, as some foreign cards will have: an RSA key or signature is 256 bytes, where one for EC is 64
		EmulatedMts7CardIssuer rsaIssuer = EmulatedMts7CardIssuer.rsa(10, "10:1");
		KeyPair rsaKeyPair = EmulatedMts7CardIssuer.generateRsaKeyPair();

		// up to 512 bytes, if either the card or the issuer has an RSA key
		assertReadWithOneSignature(EmulatedMts7Card.newBuilder(issuer10).withKeyPair(rsaKeyPair), 2, 1);
		assertReadWithOneSignature(EmulatedMts7Card.newBuilder(rsaIssuer), 2, 1);
		// up to 768 bytes, if both do
		assertReadWithOneSignature(EmulatedMts7Card.newBuilder(rsaIssuer).withKeyPair(rsaKeyPair), 3, 2);
	}

	private static void assertReadWithOneSignature(EmulatedMts7Card.Builder builder, int responses, int expectedMessages) throws Exception {
		// at most 256 bytes in each response
		EmulatedMts7Card card = builder.asSamtrafikenCard().build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = read(card, messages);

		assertEquals(expectedMessages, messages.messages.size());
		assertEquals(responses - 1, names(exchanges).stream().filter("GET RESPONSE"::equals).count());
		assertThat(names(card.getCommands())).containsOnlyOnce("SELECT", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testCardWhichSaysInTheMessageThatItReturnsLongerResponsesIsReadWithAShortLe() throws Exception {
		// The reader supports extended length, and the card says that it does in the response to a command of the message, which is SELECT or GET DATA. It has
		// been asked for its MTB by then, with a short Le, and the read goes on with that: the card is not read again, and signs once.
		EmulatedMts7CardIssuer rsaIssuer = EmulatedMts7CardIssuer.rsa(10, "10:1");

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(rsaIssuer).build();
		assertReadInOneMessageWithAShortLe(card, null, "SELECT", "GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");

		EmulatedMts7Card withoutData = EmulatedMts7Card.newBuilder(rsaIssuer).withSelectApplication(select -> select.empty()).build();
		assertReadInOneMessageWithAShortLe(withoutData, select(withoutData), "SELECT", "GET DATA 6E", "GET NEXT DATA", "GET RESPONSE",
				"INTERNAL AUTHENTICATE");
	}

	private static void assertReadInOneMessageWithAShortLe(EmulatedMts7Card card, byte[] selectApplicationResponse, String... expected) throws Exception {
		Messages messages = new Messages(Mts7BulkExchange.withExtendedLength(Mts7BulkExchange.over(card), true));

		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3)).createCard(messages, selectApplicationResponse);

		assertEquals(1, messages.messages.size());
		assertThat(names(exchanges)).containsExactly(expected);
		assertThat(names(card.getCommands())).containsExactly(expected);
		assertVerified(exchanges);
	}

	@Test
	public void testCardWhichReturnsItsMtbToAnExtendedLeOnlyIsReadAgain() throws Exception {
		// Every card is to return its MTB to a short Le, and this one does not. It says in the message that it returns longer responses, so it is asked with an
		// extended Le after all, as when it is read one command at a time.
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer71).build();
		Mts7Exchange extendedLeOnly = command -> {
			if (Arrays.equals(command, Mts7ReaderCommands.getNextData(false))) {
				return new byte[] { 0x67, 0x00 };
			}
			return card.transceive(command);
		};
		Messages messages = new Messages(Mts7BulkExchange.withExtendedLength(Mts7BulkExchange.over(extendedLeOnly), true));

		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3)).createCard(messages, null);

		// the message, and one for each command
		assertEquals(1 + 3, messages.messages.size());
		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA (extended)", "INTERNAL AUTHENTICATE");
		assertThat(names(card.getCommands())).containsOnlyOnce("INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testCardWhichDoesNotSignAfterAGetResponseWithNothingLeftIsReadWithoutSpeculativeGetResponses() throws Exception {
		EmulatedMts7Card card = norwayPrototype1().build();
		boolean[] nothingLeft = new boolean[1];
		Mts7Exchange notSigning = command -> {
			if (nothingLeft[0] && (command[1] & 0xFF) == 0x88) {
				return new byte[] { 0x69, (byte) 0x85 };
			}
			byte[] response = card.transceive(command);
			nothingLeft[0] = isNothingLeft(command, response);
			return response;
		};

		// not solved: it answers as a card which does not sign at all, so it is blamed
		UnexpectedCardResponseException e = assertThrows(UnexpectedCardResponseException.class,
				() -> new Mts7BulkApduExchangesFactory(new Random(3)).createCard(Mts7BulkExchange.over(notSigning), notSigning.transceive(SELECT)));
		assertEquals("INTERNAL AUTHENTICATE", name(e.getCommand()));

		Messages messages = new Messages(notSigning);
		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3), 0).createCard(messages, notSigning.transceive(SELECT));

		assertEquals(1, messages.messages.size());
		assertVerified(exchanges);
	}

	@Test
	public void testSelectApplicationInPartsGoesOnWithWhatWasPlanned() throws Exception {
		// SELECT is in the message, and is answered in two parts. The next message has the GET RESPONSE for the second, and all of what was planned after
		// SELECT, also the GET RESPONSE for the MTB, which is 256 bytes and 2 more: without it, INTERNAL AUTHENTICATE would cut off the 2.
		EmulatedMts7Card card = samtrafiken().withSelectApplication(select -> select.inParts(32)).build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3)).createCard(messages, null);

		assertEquals(2, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("SELECT", "GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertThat(messages.names(1)).containsExactly("GET RESPONSE", "GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		// not read again, and one signature
		assertThat(names(card.getCommands())).containsExactly("SELECT", "GET RESPONSE", "GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertThat(names(exchanges)).containsExactly("SELECT", "GET RESPONSE", "GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testApplicationRelatedDataInPartsGoesOnWithWhatWasPlanned() throws Exception {
		// as for SELECT, for the GET DATA which is first in the message if the select application response has no application-related data
		EmulatedMts7Card card = samtrafiken().withSelectApplication(select -> select.empty()).withGetApplicationRelatedData(data -> data.inParts(32)).build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = read(card, messages);

		assertEquals(2, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("GET DATA 6E", "GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertThat(messages.names(1)).containsExactly("GET RESPONSE", "GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertThat(names(card.getCommands())).containsExactly("SELECT", "GET DATA 6E", "GET RESPONSE", "GET NEXT DATA", "GET RESPONSE",
				"INTERNAL AUTHENTICATE");
		assertThat(names(exchanges)).containsExactlyElementsOf(names(card.getCommands()));
		assertVerified(exchanges);
	}

	@Test
	public void testCardIsNotAskedToSignIfItDoesNotReturnTheMtb() throws Exception {
		EmulatedMts7Card card = norwayPrototype1().build();
		Messages messages = new Messages(card);
		byte[] select = select(card);
		// the MTB has been returned already, so the card has no next
		card.transceive(hexStringToByteArray("00CC7F2100"));

		UnexpectedCardResponseException e = assertThrows(UnexpectedCardResponseException.class,
				() -> new Mts7BulkApduExchangesFactory(new Random(3)).createCard(messages, select));

		assertArrayEquals(new byte[] { 0x6A, (byte) 0x88 }, e.getResponse());
		assertEquals(1, messages.messages.size());
		assertThat(names(card.getCommands())).containsExactly("SELECT", "GET NEXT DATA", "GET NEXT DATA");
	}

	@Test
	public void testCardWhichSaysThatThereIsMoreAndThenHasNothingLeftIsAskedToSign() throws Exception {
		// not solved: an accept list is the same whatever the card answered before, so 6883 to the GET RESPONSE lets the message go on, as for a card whose
		// MTB was in one response. The card signs, and the read fails as when it is read one command at a time.
		EmulatedMts7Card card = samtrafiken().build();
		Messages messages = new Messages(Mts7BulkExchange.over(command -> {
			if ((command[1] & 0xFF) == 0xC0) {
				// not sent to the card
				return new byte[] { 0x68, (byte) 0x83 };
			}
			return card.transceive(command);
		}));

		assertThrows(Mts7Exception.class, () -> new Mts7BulkApduExchangesFactory(new Random(3)).createCard(messages, select(card)));

		assertEquals(1, messages.messages.size());
		assertThat(names(card.getCommands())).containsExactly("SELECT", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
	}

	@Test
	public void testSelectApplicationWhichFailedIsNotFollowedByCommands() throws Exception {
		EmulatedMts7Card card = norwayPrototype1().build();
		Messages messages = new Messages(card);

		assertThrows(UnableToSelectApplicationException.class,
				() -> new Mts7BulkApduExchangesFactory(new Random(3)).createCard(messages, new byte[] { 0x6A, (byte) 0x82 }));

		assertEquals(0, messages.messages.size());
		assertEquals(0, card.getCommands().size());
	}

	@Test
	public void testStatusOfGetResponseWhichIsNotKnownTakesAnotherMessage() throws Exception {
		// a card which answers a GET RESPONSE which it has nothing left for with something which has not been seen: the message stops before INTERNAL
		// AUTHENTICATE, which is sent in the next
		EmulatedMts7Card card = norwayPrototype1().build();
		Messages messages = new Messages(Mts7BulkExchange.over(command -> {
			if ((command[1] & 0xFF) == 0xC0) {
				// not sent to the card
				return new byte[] { 0x69, (byte) 0x85 };
			}
			return card.transceive(command);
		}));

		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3)).createCard(messages, select(card));

		assertEquals(2, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertThat(messages.names(1)).containsExactly("INTERNAL AUTHENTICATE");
		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testMtbInMoreResponsesThanThereAreGetResponsesInTheMessage() throws Exception {
		// 100 bytes of the MTB, 100 and 42: the message stops after the second, as the card says that there is more, and does not ask for a signature which
		// cuts off the rest of the MTB
		EmulatedMts7Card card = norwayPrototype1().withGetMobileTicketBundle(bundle -> bundle.inParts(100)).build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = read(card, messages);

		assertThat(names(card.getCommands())).containsExactly("SELECT", "GET NEXT DATA", "GET RESPONSE", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertEquals(2, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		// the read goes on with the GET RESPONSE which was not planned, and what was planned after it
		assertThat(messages.names(1)).containsExactly("GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA", "GET RESPONSE", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testMoreGetResponsesInTheMessageForAMtbInMoreResponses() throws Exception {
		EmulatedMts7Card card = norwayPrototype1().withGetMobileTicketBundle(bundle -> bundle.inParts(100)).build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3), 2).createCard(messages, select(card));

		assertEquals(1, messages.messages.size());
		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA", "GET RESPONSE", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testWithoutGetResponsesInTheMessageAMtbInTwoResponsesTakesAnotherMessage() throws Exception {
		EmulatedMts7Card card = samtrafiken().build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3), 0).createCard(messages, select(card));

		assertEquals(2, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertThat(messages.names(1)).containsExactly("GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testTransportWhichDoesNotStopReadsTheCardAgain() throws Exception {
		// the message is sent as it is, so INTERNAL AUTHENTICATE is sent before the card has returned all of its MTB: the card is not in the state which the
		// sequential read needs, so it is read again from SELECT, one command at a time
		EmulatedMts7Card card = norwayPrototype1().withGetMobileTicketBundle(bundle -> bundle.inParts(100)).build();
		Messages messages = new Messages((Mts7BulkExchange) instructions -> {
			List<byte[]> responses = new ArrayList<>();
			for (Mts7BulkInstruction instruction : instructions) {
				responses.add(card.transceive(instruction.getCommand()));
			}
			return responses;
		});

		Mts7ApduExchanges exchanges = read(card, messages);

		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA", "GET RESPONSE", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertThat(names(card.getCommands())).containsExactly("SELECT", "GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE", "SELECT", "GET NEXT DATA",
				"GET RESPONSE", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		// the message, and each of the commands of the second read
		assertEquals(1 + 5, messages.messages.size());
		assertVerified(exchanges);
	}

	@Test
	public void testCardWhichRejectsExtendedLengthAfterSayingThatItSupportsIt() throws Exception {
		// the card says that it returns responses of 1000 bytes, and the reader supports extended length, so the message has GET NEXT DATA with an extended
		// Le, which the card rejects: the message stops, and the commands are sent as when they are read one at a time
		EmulatedMts7Card pristine = EmulatedMts7Card.newBuilder(issuer71).withExtendedLength(false).withExtendedLengthInformation(1000, 1000).build();
		EmulatedMts7Card card = pristine.copy();
		EmulatedMts7Card forOneAtATime = pristine.copy();
		Messages messages = new Messages(Mts7BulkExchange.withExtendedLength(Mts7BulkExchange.over(card), true));

		Mts7ApduExchanges exchanges = read(card, messages);
		Mts7ApduExchanges oneAtATime = new Mts7ApduExchangesFactory(new Random(3)).createCard(Mts7Exchange.withExtendedLength(forOneAtATime, true), null);

		assertThat(messages.names(0)).containsExactly("GET NEXT DATA (extended)", "GET RESPONSE (extended)", "INTERNAL AUTHENTICATE");
		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA (extended)", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertThat(names(exchanges)).containsExactlyElementsOf(names(oneAtATime));
		// the read goes on with GET NEXT DATA with a short Le, and INTERNAL AUTHENTICATE: the GET RESPONSE which was planned has an extended Le, so it is not
		// sent
		assertEquals(2, messages.messages.size());
		assertThat(messages.names(1)).containsExactly("GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testCardWhichRejectsAShortLeIsBlamedAsWhenReadOneCommandAtATime() throws Exception {
		// 6700 to a short Le of 00: there is no other length to send the command with
		EmulatedMts7Card pristine = norwayPrototype1().withGetMobileTicketBundle(bundle -> bundle.retried()).build();
		EmulatedMts7Card card = pristine.copy();
		EmulatedMts7Card forOneAtATime = pristine.copy();

		UnexpectedCardResponseException bulk = assertThrows(UnexpectedCardResponseException.class, () -> read(card, new Messages(card)));
		UnexpectedCardResponseException oneAtATime = assertThrows(UnexpectedCardResponseException.class,
				() -> new Mts7ApduExchangesFactory(new Random(3)).createCard(forOneAtATime, null));

		assertArrayEquals(oneAtATime.getCommand(), bulk.getCommand());
		assertArrayEquals(oneAtATime.getResponse(), bulk.getResponse());
		// and the card was not asked to sign
		assertThat(names(card.getCommands())).containsExactly("SELECT", "GET NEXT DATA");
	}

	@Test
	public void testCardWhichAsksForTheExactLeIsReadInTwoMessages() throws Exception {
		// the message stops at the 6C F2, and the read goes on with the command which the factory sends again with that Le, and what was planned after it
		EmulatedMts7Card pristine = norwayPrototype1().build();
		EmulatedMts7Card card = pristine.copy();
		EmulatedMts7Card forOneAtATime = pristine.copy();
		Messages messages = new Messages(Mts7BulkExchange.over(askingForTheExactLe(card)));

		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3)).createCard(messages, select(card));
		Mts7ApduExchanges oneAtATime = new Mts7ApduExchangesFactory(new Random(3)).createCard(askingForTheExactLe(forOneAtATime), null);

		assertEquals(2, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertThat(messages.names(1)).containsExactly("GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertThat(messages.messages.get(1).get(0).getCommand()).isEqualTo(hexStringToByteArray("00CC7F21F2"));
		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertThat(names(exchanges)).containsExactlyElementsOf(names(oneAtATime));
		assertThat(exchanges.getExchanges().get(1).getResponse()).containsExactly(0x6C, 0xF2);
		assertVerified(exchanges);
	}

	@Test
	public void testCardWhichSupportsExtendedLengthIsReadInOneMessageWithAnExtendedLe() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer71).build();
		Messages messages = new Messages(Mts7BulkExchange.withExtendedLength(Mts7BulkExchange.over(card), true));

		Mts7ApduExchanges exchanges = read(card, messages);

		assertEquals(1, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("GET NEXT DATA (extended)", "GET RESPONSE (extended)", "INTERNAL AUTHENTICATE");
		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA (extended)", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testSelectApplicationResponseInPartsIsReadOneCommandAtATime() throws Exception {
		EmulatedMts7Card card = norwayPrototype1().withSelectApplication(select -> select.inParts(16)).build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = read(card, messages);

		assertThat(names(exchanges)).containsExactly("SELECT", "GET RESPONSE", "GET RESPONSE", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertEquals(4, messages.messages.size());
		for (List<Mts7BulkInstruction> message : messages.messages) {
			assertEquals(1, message.size());
		}
		assertVerified(exchanges);
	}

	@Test
	public void testManyReadsWithOneInstance() throws Exception {
		Mts7BulkApduExchangesFactory factory = new Mts7BulkApduExchangesFactory();
		Supplier<EmulatedMts7Card> cards = () -> samtrafiken().build();

		for (int i = 0; i < 3; i++) {
			EmulatedMts7Card card = cards.get();
			Messages messages = new Messages(card);

			Mts7ApduExchanges exchanges = factory.createCard(messages, select(card));

			assertEquals(1, messages.messages.size());
			assertVerified(exchanges);
		}
	}

	@Test
	public void testTransportWhichAnswersWithNoResponsesOrTooManyIsAnError() throws Exception {
		EmulatedMts7Card card = norwayPrototype1().build();
		byte[] select = select(card);

		assertThrows(IOException.class, () -> new Mts7BulkApduExchangesFactory().createCard(instructions -> Collections.<byte[]>emptyList(), select));
		assertThrows(IOException.class, () -> new Mts7BulkApduExchangesFactory().createCard(instructions -> {
			List<byte[]> responses = new ArrayList<>();
			for (int i = 0; i <= instructions.size(); i++) {
				responses.add(new byte[] { (byte) 0x90, 0x00 });
			}
			return responses;
		}, select));
	}

	@Test
	public void testTransportWhichCannotReachTheCardIsAnIOException() throws Exception {
		EmulatedMts7Card card = norwayPrototype1().build();
		byte[] select = select(card);

		IOException e = assertThrows(IOException.class, () -> new Mts7BulkApduExchangesFactory().createCard(instructions -> {
			throw new IOException("The card is gone");
		}, select));

		assertEquals("The card is gone", e.getMessage());
	}

	@Test
	public void testCardWhichRejectsAnExtendedGetResponseDoesNotGetTheOtherPlannedOnesAgain() throws Exception {
		// the same by default: where the GET RESPONSE commands which were left were sent again with the short one, rejected again, and the read started over
		EmulatedMts7Card pristine = EmulatedMts7Card.newBuilder(issuer71).withGetMobileTicketBundle(bundle -> bundle.inParts(60)).build();
		EmulatedMts7Card card = pristine.copy();
		EmulatedMts7Card forOneAtATime = pristine.copy();
		Messages messages = new Messages(Mts7BulkExchange.withExtendedLength(Mts7BulkExchange.over(rejectingAnExtendedGetResponse(card)), true));

		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3), 4).createCard(messages, select(card));
		Mts7ApduExchanges oneAtATime = new Mts7ApduExchangesFactory(new Random(3))
				.createCard(Mts7Exchange.withExtendedLength(rejectingAnExtendedGetResponse(forOneAtATime), true), null);

		// the SELECT of the test only, so not read again
		assertEquals(1, names(card.getCommands()).stream().filter("SELECT"::equals).count());
		assertThat(names(exchanges)).containsExactlyElementsOf(names(oneAtATime));
		assertThat(messages.names(0)).containsExactly("GET NEXT DATA (extended)", "GET RESPONSE (extended)", "GET RESPONSE (extended)",
				"GET RESPONSE (extended)", "GET RESPONSE (extended)", "INTERNAL AUTHENTICATE");
		// the short GET RESPONSE commands are sent with INTERNAL AUTHENTICATE, so one to a message
		assertEquals(5, messages.messages.size());
		for (int i = 1; i < messages.messages.size(); i++) {
			assertThat(messages.names(i).get(0)).isEqualTo("GET RESPONSE");
			assertThat(messages.names(i)).doesNotContain("GET RESPONSE (extended)");
		}
		assertVerified(exchanges);
	}

	@Test
	public void testCardWhichRejectsAnExtendedLeForGetNextDataAndGetResponseIsNotReadAgain() throws Exception {
		// the message which is rejected, one with the short GET NEXT DATA, and one for each of the four GET RESPONSE commands
		assertNotReadAgainIfAnExtendedLeIsRejectedForGetNextDataAndGetResponse(new Mts7BulkApduExchangesFactory(new Random(3), 1), 6);
	}

	@Test
	public void testNegativeNumberOfGetResponses() {
		assertThrows(IllegalArgumentException.class, () -> new Mts7BulkApduExchangesFactory(new Random(), -1));
	}
}
