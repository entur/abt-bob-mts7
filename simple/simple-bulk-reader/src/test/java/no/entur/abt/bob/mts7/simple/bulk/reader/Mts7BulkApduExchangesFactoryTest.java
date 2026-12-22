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

import no.entur.abt.bob.mts7.api.apdu.ResponseAPDU;
import no.entur.abt.bob.mts7.api.exception.MalformedCardResponseException;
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
			// the message has a GET RESPONSE for every card
			assertThat(messages.names(0)).as("card " + i).containsExactly("GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
			// but the card is sent what it is sent when it is read one command at a time, which is what it takes messages to read it then
			assertThat(names(card.getCommands())).as("card " + i).containsExactlyElementsOf(withSelect(oneAtATime.get(i)));
			assertThat(names(exchanges)).as("card " + i).containsExactlyElementsOf(withSelect(oneAtATime.get(i)));
			assertVerified(exchanges);
		}
	}

	@Test
	public void testMoreGetResponsesInTheMessageCostACardWithAShortMtbNothing() throws Exception {
		EmulatedMts7Card card = norwayPrototype1().build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3), 4).createCard(messages, select(card));

		assertEquals(1, messages.messages.size());
		assertEquals(4, messages.names(0).stream().filter("GET RESPONSE"::equals).count());
		assertThat(names(card.getCommands())).containsExactlyElementsOf(withSelect(MTB_IN_ONE_RESPONSE));
		assertVerified(exchanges);
	}

	@Test
	public void testCardsSeenSoFarAreReadInOneMessageAlsoIfTheyAreSentAllOfIt() throws Exception {
		// with what each of the real cards answered to a GET RESPONSE which it had nothing left for
		for (int speculativeGetResponses = 1; speculativeGetResponses <= 2; speculativeGetResponses++) {
			assertReadInOneMessageWhichIsSentAsItIs(norwayPrototype1().build(), "6883", speculativeGetResponses, MTB_IN_ONE_RESPONSE);
			assertReadInOneMessageWhichIsSentAsItIs(fidesmo().build(), "6D00", speculativeGetResponses, MTB_IN_ONE_RESPONSE);
			assertReadInOneMessageWhichIsSentAsItIs(samtrafiken().build(), "6F00", speculativeGetResponses, MTB_IN_TWO_RESPONSES);
		}
	}

	private static void assertReadInOneMessageWhichIsSentAsItIs(EmulatedMts7Card card, String nothingLeft, int speculativeGetResponses,
			List<String> oneAtATime) throws Exception {
		Messages messages = new Messages(sendingEverything(answeringNothingLeftWith(hexStringToByteArray(nothingLeft), card)));

		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3), speculativeGetResponses).createCard(messages, select(card));

		assertEquals(1, messages.messages.size(), nothingLeft + " to " + speculativeGetResponses + " GET RESPONSE");
		// the card was sent all of them, and what it had nothing left for is not among the exchanges
		assertEquals(speculativeGetResponses, names(card.getCommands()).stream().filter("GET RESPONSE"::equals).count());
		assertThat(names(exchanges)).containsExactlyElementsOf(withSelect(oneAtATime));
		assertVerified(exchanges);
	}

	@Test
	public void testTheMessageOfTheCardsSeenSoFar() throws Exception {
		EmulatedMts7Card card = fidesmo().build();
		Messages messages = new Messages(card);

		read(card, messages);

		List<byte[]> message = messages.messages.get(0);
		assertEquals(3, message.size());
		assertThat(message.get(0)).isEqualTo(hexStringToByteArray("00CC7F2100"));
		assertThat(message.get(1)).isEqualTo(hexStringToByteArray("00C0000000"));
		// with the challenge of the read
		assertThat(message.get(2)).startsWith(hexStringToByteArray("0088000020")).hasSize(5 + 32 + 1);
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
	public void testCardWhichDoesNotSignAfterAGetResponseWithNothingLeft() throws Exception {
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

		// it is not sent one
		Messages messages = new Messages(notSigning);
		assertVerified(new Mts7BulkApduExchangesFactory(new Random(3)).createCard(messages, notSigning.transceive(SELECT)));
		assertEquals(1, messages.messages.size());

		// not solved: if it is sent all of the message, it answers as a card which does not sign at all, so it is blamed
		UnexpectedCardResponseException e = assertThrows(UnexpectedCardResponseException.class,
				() -> new Mts7BulkApduExchangesFactory(new Random(3)).createCard(sendingEverything(notSigning), notSigning.transceive(SELECT)));
		assertEquals("INTERNAL AUTHENTICATE", name(e.getCommand()));

		// but not if there is no GET RESPONSE in the message
		assertVerified(new Mts7BulkApduExchangesFactory(new Random(3), 0).createCard(sendingEverything(notSigning), notSigning.transceive(SELECT)));
	}

	@Test
	public void testSelectApplicationInPartsGoesOnWithWhatWasPlanned() throws Exception {
		// SELECT is in the message, and is answered in two parts. The next message has the GET RESPONSE for the second, and one in case there is a third, and
		// all of what was planned after SELECT, also the GET RESPONSE for the MTB, which is 256 bytes and 2 more.
		EmulatedMts7Card card = samtrafiken().withSelectApplication(select -> select.inParts(32)).build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3)).createCard(messages, null);

		assertEquals(2, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("SELECT", "GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertThat(messages.names(1)).containsExactly("GET RESPONSE", "GET RESPONSE", "GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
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
		assertThat(messages.names(1)).containsExactly("GET RESPONSE", "GET RESPONSE", "GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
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
	public void testCardIsNotAskedToSignIfItSaysThatThereIsMoreAndThenDoesNotReturnIt() throws Exception {
		// with a status word which another card answers to a GET RESPONSE which it has nothing left for: here, it is that the rest of the MTB is missing
		EmulatedMts7Card card = samtrafiken().build();
		Messages messages = new Messages(Mts7BulkExchange.over(command -> {
			if ((command[1] & 0xFF) == 0xC0) {
				// not sent to the card
				return new byte[] { 0x68, (byte) 0x83 };
			}
			return card.transceive(command);
		}));

		UnexpectedCardResponseException e = assertThrows(UnexpectedCardResponseException.class,
				() -> new Mts7BulkApduExchangesFactory(new Random(3)).createCard(messages, select(card)));

		assertEquals("GET RESPONSE", name(e.getCommand()));
		assertEquals(1, messages.messages.size());
		assertThat(names(card.getCommands())).containsExactly("SELECT", "GET NEXT DATA");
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
	public void testTransportWhichEndsTheMessageWhereItShouldLeaveOutAGetResponse() throws Exception {
		// it is right not to send the GET RESPONSE, and could have gone on with INTERNAL AUTHENTICATE, which is sent in the next message instead
		EmulatedMts7Card card = norwayPrototype1().build();
		Messages messages = new Messages((Mts7BulkExchange) commands -> {
			List<byte[]> responses = new ArrayList<>(Collections.<byte[]>nCopies(commands.size(), null));
			responses.set(0, card.transceive(commands.get(0)));
			return responses;
		});

		Mts7ApduExchanges exchanges = read(card, messages);

		assertEquals(2, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertThat(messages.names(1)).containsExactly("INTERNAL AUTHENTICATE");
		assertThat(names(card.getCommands())).containsExactlyElementsOf(withSelect(MTB_IN_ONE_RESPONSE));
		assertThat(names(exchanges)).containsExactlyElementsOf(names(card.getCommands()));
		assertVerified(exchanges);
	}

	@Test
	public void testTransportWhichCanOnlyEndTheMessageDoesAsItShouldWithoutGetResponsesInIt() throws Exception {
		// a GET RESPONSE is only ever the first command of a message, so there is none to leave out
		assertReadByEndingTheMessage(norwayPrototype1().build(), 1, MTB_IN_ONE_RESPONSE);
		assertReadByEndingTheMessage(samtrafiken().build(), 2, MTB_IN_TWO_RESPONSES);
	}

	private static void assertReadByEndingTheMessage(EmulatedMts7Card card, int expectedMessages, List<String> expectedCommands) throws Exception {
		// ends the message at the first response which is not success
		Messages messages = new Messages((Mts7BulkExchange) commands -> {
			List<byte[]> responses = new ArrayList<>(Collections.<byte[]>nCopies(commands.size(), null));
			for (int i = 0; i < commands.size() && (i == 0 || ResponseAPDU.isSuccess(responses.get(i - 1))); i++) {
				responses.set(i, card.transceive(commands.get(i)));
			}
			return responses;
		});

		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3), 0).createCard(messages, select(card));

		assertEquals(expectedMessages, messages.messages.size());
		assertThat(names(card.getCommands())).containsExactlyElementsOf(withSelect(expectedCommands));
		assertThat(names(exchanges)).containsExactlyElementsOf(withSelect(expectedCommands));
		assertVerified(exchanges);
	}

	@Test
	public void testTransportWhichLeavesOutAGetResponseWhichIsNeededReadsTheCardAgain() throws Exception {
		// the card said that there is more, and is sent INTERNAL AUTHENTICATE, which cuts it off
		EmulatedMts7Card card = samtrafiken().build();
		Messages messages = new Messages((Mts7BulkExchange) commands -> {
			List<byte[]> responses = new ArrayList<>();
			for (byte[] command : commands) {
				boolean leftOut = commands.size() > 1 && name(command).equals("GET RESPONSE");
				responses.add(leftOut ? null : card.transceive(command));
			}
			return responses;
		});

		Mts7ApduExchanges exchanges = read(card, messages);

		// the message, and each of the commands of the second read
		assertEquals(1 + 4, messages.messages.size());
		assertThat(names(exchanges)).containsExactlyElementsOf(withSelect(MTB_IN_TWO_RESPONSES));
		assertVerified(exchanges);
	}

	@Test
	public void testMtbInMoreResponsesThanThereAreGetResponsesInTheMessage() throws Exception {
		// 100 bytes of the MTB, 100 and 42: the message ends after the second, as the card says that there is more, and does not ask for a signature which
		// cuts off the rest of the MTB
		EmulatedMts7Card card = norwayPrototype1().withGetMobileTicketBundle(bundle -> bundle.inParts(100)).build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = read(card, messages);

		assertThat(names(card.getCommands())).containsExactly("SELECT", "GET NEXT DATA", "GET RESPONSE", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertEquals(2, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		// the read goes on with the GET RESPONSE which was not planned, one more in case there is still more, and what was planned after it
		assertThat(messages.names(1)).containsExactly("GET RESPONSE", "GET RESPONSE", "INTERNAL AUTHENTICATE");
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
	public void testTransportWhichSendsEverythingReadsACardWithMoreOfItsMtbAgain() throws Exception {
		// the message is sent as it is, so INTERNAL AUTHENTICATE is sent before the card has returned all of its MTB: the card is not in the state which the
		// sequential read needs, so it is read again from SELECT, one command at a time
		EmulatedMts7Card card = norwayPrototype1().withGetMobileTicketBundle(bundle -> bundle.inParts(100)).build();
		Messages messages = new Messages(sendingEverything(card));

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
		// Le, which the card rejects: the message ends, and the commands are sent as when they are read one at a time
		EmulatedMts7Card pristine = EmulatedMts7Card.newBuilder(issuer71).withExtendedLength(false).withExtendedLengthInformation(1000, 1000).build();
		EmulatedMts7Card card = pristine.copy();
		EmulatedMts7Card forOneAtATime = pristine.copy();
		Messages messages = new Messages(Mts7BulkExchange.withExtendedLength(Mts7BulkExchange.over(card), true));

		Mts7ApduExchanges exchanges = read(card, messages);
		Mts7ApduExchanges oneAtATime = new Mts7ApduExchangesFactory(new Random(3)).createCard(Mts7Exchange.withExtendedLength(forOneAtATime, true), null);

		assertThat(messages.names(0)).containsExactly("GET NEXT DATA (extended)", "GET RESPONSE (extended)", "INTERNAL AUTHENTICATE");
		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA (extended)", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertThat(names(exchanges)).containsExactlyElementsOf(names(oneAtATime));
		// the read goes on with a short Le, also for the GET RESPONSE
		assertEquals(2, messages.messages.size());
		assertThat(messages.names(1)).containsExactly("GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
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
		// the message ends at the 6C F2, and the read goes on with the command which the factory sends again with that Le, and what was planned after it
		EmulatedMts7Card pristine = norwayPrototype1().build();
		EmulatedMts7Card card = pristine.copy();
		EmulatedMts7Card forOneAtATime = pristine.copy();
		Messages messages = new Messages(Mts7BulkExchange.over(askingForTheExactLe(card)));

		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3)).createCard(messages, select(card));
		Mts7ApduExchanges oneAtATime = new Mts7ApduExchangesFactory(new Random(3)).createCard(askingForTheExactLe(forOneAtATime), null);

		assertEquals(2, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertThat(messages.names(1)).containsExactly("GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertThat(messages.messages.get(1).get(0)).isEqualTo(hexStringToByteArray("00CC7F21F2"));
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
		for (List<byte[]> message : messages.messages) {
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
	public void testTransportWhichDoesNotAnswerWithOneResponseForEachCommandIsAnError() throws Exception {
		EmulatedMts7Card card = norwayPrototype1().build();
		byte[] select = select(card);

		assertThrows(IOException.class, () -> new Mts7BulkApduExchangesFactory().createCard(commands -> null, select));
		for (int responses : new int[] { 0, 1, 2, 4 }) {
			IOException e = assertThrows(IOException.class, () -> new Mts7BulkApduExchangesFactory()
					.createCard(commands -> Collections.nCopies(responses, new byte[] { (byte) 0x90, 0x00 }), select));
			assertThat(e).hasMessageContaining("Expected 3 responses").hasMessageContaining("got " + responses);
		}
	}

	@Test
	public void testMissingResponseIsBlamedOnTheReaderAsWhenReadOneCommandAtATime() throws Exception {
		// to each of the commands, of which the first is GET NEXT DATA
		for (int ins : new int[] { 0xCC, 0xC0, 0x88 }) {
			EmulatedMts7Card pristine = samtrafiken().build();
			EmulatedMts7Card card = pristine.copy();
			EmulatedMts7Card forOneAtATime = pristine.copy();

			assertThrows(MalformedCardResponseException.class, () -> new Mts7BulkApduExchangesFactory(new Random(3))
					.createCard(Mts7BulkExchange.over(command -> (command[1] & 0xFF) == ins ? null : card.transceive(command)), select(card)));
			assertThrows(MalformedCardResponseException.class, () -> new Mts7ApduExchangesFactory(new Random(3))
					.createCard(command -> (command[1] & 0xFF) == ins ? null : forOneAtATime.transceive(command), null));
		}
	}

	@Test
	public void testTransportWhichChangesTheCommandsWhichItIsGiven() throws Exception {
		// they are copies, so it changes neither the exchanges nor what is sent in the next read
		EmulatedMts7Card pristine = samtrafiken().build();
		EmulatedMts7Card first = pristine.copy();
		EmulatedMts7Card second = pristine.copy();
		Mts7BulkExchange changing = commands -> {
			List<byte[]> sent = new ArrayList<>();
			for (byte[] command : commands) {
				sent.add(command.clone());
				Arrays.fill(command, (byte) 0xFF);
			}
			return Mts7BulkExchange.over(first).transceive(sent);
		};

		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3)).createCard(changing, null);

		assertThat(names(exchanges)).containsExactlyElementsOf(withSelect(MTB_IN_TWO_RESPONSES));
		assertVerified(exchanges);
		assertVerified(new Mts7BulkApduExchangesFactory(new Random(3)).createCard(Mts7BulkExchange.over(second), null));
		assertThat(names(second.getCommands())).containsExactlyElementsOf(withSelect(MTB_IN_TWO_RESPONSES));
	}

	@Test
	public void testTransportWhichCannotReachTheCardIsAnIOException() throws Exception {
		EmulatedMts7Card card = norwayPrototype1().build();
		byte[] select = select(card);

		IOException e = assertThrows(IOException.class, () -> new Mts7BulkApduExchangesFactory().createCard(commands -> {
			throw new IOException("The card is gone");
		}, select));

		assertEquals("The card is gone", e.getMessage());
	}

	@Test
	public void testCardWhichRejectsAnExtendedGetResponseDoesNotGetTheOtherPlannedOnesAgain() throws Exception {
		// four GET RESPONSE commands are planned, with an extended Le, and the card rejects the first: the read goes on with a short one, and four more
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
		assertEquals(2, messages.messages.size());
		assertThat(messages.names(1)).containsExactly("GET RESPONSE", "GET RESPONSE", "GET RESPONSE", "GET RESPONSE", "GET RESPONSE",
				"INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testCardWhichRejectsAnExtendedLeForGetNextDataAndGetResponseIsNotReadAgain() throws Exception {
		// the message which is rejected, one for GET NEXT DATA and the first GET RESPONSE, and one for each two of the three which are left
		assertNotReadAgainIfAnExtendedLeIsRejectedForGetNextDataAndGetResponse(new Mts7BulkApduExchangesFactory(new Random(3), 1), 4);
	}

	@Test
	public void testNegativeNumberOfGetResponses() {
		assertThrows(IllegalArgumentException.class, () -> new Mts7BulkApduExchangesFactory(new Random(), -1));
	}
}
