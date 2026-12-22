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
import java.util.function.UnaryOperator;

import org.junit.jupiter.api.Test;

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

	private static Mts7BulkApduExchangesFactory factory(int speculativeGetResponses) {
		return new Mts7BulkApduExchangesFactory(new Random(3), speculativeGetResponses);
	}

	@Test
	public void testCardWithAnMtbInOneResponseIsReadInOneMessage() throws Exception {
		for (EmulatedMts7Card.Builder builder : Arrays.asList(norwayPrototype1(), fidesmo())) {
			for (CardReader cardReader : CardReader.values()) {
				EmulatedMts7Card card = builder.build();
				Messages messages = new Messages(cardReader.over(card));

				Mts7ApduExchanges exchanges = read(card, messages);

				assertEquals(1, messages.messages.size(), cardReader.name());
				assertThat(messages.names(0)).containsExactlyElementsOf(MTB_IN_ONE_RESPONSE);
				// what it is sent when it is read one command at a time, which is also how many messages that takes
				assertThat(names(card.getCommands())).containsExactlyElementsOf(withSelect(MTB_IN_ONE_RESPONSE));
				assertThat(names(exchanges)).containsExactlyElementsOf(withSelect(MTB_IN_ONE_RESPONSE));
				assertVerified(exchanges);
			}
		}
	}

	@Test
	public void testCardWithAnMtbInTwoResponsesTakesAnotherMessage() throws Exception {
		EmulatedMts7Card card = samtrafiken().build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = read(card, messages);

		assertEquals(2, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertThat(messages.names(1)).containsExactly("GET RESPONSE", "INTERNAL AUTHENTICATE");
		// the card reader stopped at the first response, so the card is sent what it is sent when it is read one command at a time
		assertThat(names(card.getCommands())).containsExactlyElementsOf(withSelect(MTB_IN_TWO_RESPONSES));
		assertThat(names(exchanges)).containsExactlyElementsOf(withSelect(MTB_IN_TWO_RESPONSES));
		assertVerified(exchanges);
	}

	@Test
	public void testTheMessage() throws Exception {
		EmulatedMts7Card card = norwayPrototype1().build();
		Messages messages = new Messages(card);

		read(card, messages);

		List<Mts7BulkCommand> message = messages.messages.get(0);
		assertEquals(2, message.size());
		assertThat(message.get(0).getCommand()).isEqualTo(hexStringToByteArray("00CC7F2100"));
		// INTERNAL AUTHENTICATE is only to be sent if the card has returned all of its MTB
		assertEquals(0x9000, message.get(0).getExpectedStatus());
		// with the challenge of the read
		assertThat(message.get(1).getCommand()).startsWith(hexStringToByteArray("0088000020")).hasSize(5 + 32 + 1);
		// nothing comes after it
		assertThat(message.get(1).hasExpectedStatus()).isFalse();
	}

	@Test
	public void testTheMessageWithGetResponses() throws Exception {
		EmulatedMts7Card pristine = samtrafiken().build();

		// how much more there is of the MTB is not known, so there is no expected status before a GET RESPONSE
		EmulatedMts7Card card = pristine.copy();
		Messages messages = new Messages(card);
		factory(1).createCard(messages, select(card));
		assertThat(messages.names(0)).containsExactly("GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertThat(messages.expected(0)).containsExactly(null, 0x9000, null);
		assertThat(messages.messages.get(0).get(1).getCommand()).isEqualTo(hexStringToByteArray("00C0000000"));

		card = pristine.copy();
		messages = new Messages(card);
		factory(3).createCard(messages, select(card));
		assertThat(messages.names(0)).containsExactly("GET NEXT DATA", "GET RESPONSE", "GET RESPONSE", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertThat(messages.expected(0)).containsExactly(null, null, null, 0x9000, null);
	}

	@Test
	public void testMessagesAndSignaturesForEachCardReader() throws Exception {
		// GET NEXT DATA and INTERNAL AUTHENTICATE
		assertMessagesAndSignatures(0, CardReader.STOPS, 1, 1, 2, 1);
		// the MTB which was not returned is read again, one command to a message
		assertMessagesAndSignatures(0, CardReader.STOPS_AND_LEAVES_OUT_THE_RESPONSE, 1, 1, 1 + 4, 1);
		// the card has signed before it returned all of its MTB
		assertMessagesAndSignatures(0, CardReader.SENDS_ALL, 1, 1, 1 + 4, 2);
		assertMessagesAndSignatures(0, CardReader.SENDS_ALL_AND_LEAVES_OUT_THE_RESPONSE, 1, 1, 1 + 4, 2);

		// with a GET RESPONSE between them, which the card with the shorter MTB answers with an error
		assertMessagesAndSignatures(1, CardReader.STOPS, 2, 1, 1, 1);
		assertMessagesAndSignatures(1, CardReader.STOPS_AND_LEAVES_OUT_THE_RESPONSE, 2, 1, 1, 1);
		assertMessagesAndSignatures(1, CardReader.SENDS_ALL, 1, 1, 1, 1);
		assertMessagesAndSignatures(1, CardReader.SENDS_ALL_AND_LEAVES_OUT_THE_RESPONSE, 1, 1, 1, 1);
	}

	// for a card with an MTB in one response, and for one with an MTB in two
	private static void assertMessagesAndSignatures(int speculativeGetResponses, CardReader cardReader, int oneResponseMessages, int oneResponseSignatures,
			int twoResponsesMessages, int twoResponsesSignatures) throws Exception {
		assertMessagesAndSignatures(speculativeGetResponses, cardReader, norwayPrototype1().build(), MTB_IN_ONE_RESPONSE, oneResponseMessages,
				oneResponseSignatures);
		assertMessagesAndSignatures(speculativeGetResponses, cardReader, fidesmo().build(), MTB_IN_ONE_RESPONSE, oneResponseMessages, oneResponseSignatures);
		assertMessagesAndSignatures(speculativeGetResponses, cardReader, samtrafiken().build(), MTB_IN_TWO_RESPONSES, twoResponsesMessages,
				twoResponsesSignatures);
	}

	private static void assertMessagesAndSignatures(int speculativeGetResponses, CardReader cardReader, EmulatedMts7Card card, List<String> oneAtATime,
			int expectedMessages, int expectedSignatures) throws Exception {
		String description = cardReader + " with " + speculativeGetResponses + " GET RESPONSE";
		Messages messages = new Messages(cardReader.over(card));

		Mts7ApduExchanges exchanges = factory(speculativeGetResponses).createCard(messages, select(card));

		assertThat(messages.messages).as(description).hasSize(expectedMessages);
		assertEquals(expectedSignatures, count("INTERNAL AUTHENTICATE", names(card.getCommands())), description);
		assertThat(names(exchanges)).as(description).containsExactlyElementsOf(withSelect(oneAtATime));
		assertVerified(exchanges);
	}

	@Test
	public void testSameExchangesAsReadingOneCommandAtATime() throws Exception {
		for (CardReader cardReader : CardReader.values()) {
			assertSameExchangesAsReadingOneCommandAtATime(cardReader, () -> new Mts7BulkApduExchangesFactory(new Random(3)));
			for (int speculativeGetResponses = 1; speculativeGetResponses <= 3; speculativeGetResponses++) {
				int getResponses = speculativeGetResponses;
				assertSameExchangesAsReadingOneCommandAtATime(cardReader, () -> factory(getResponses));
			}
		}
	}

	@Test
	public void testCardSignsAfterAGetResponseWithNothingLeftWhateverItAnswers() throws Exception {
		// with what each of the real cards answered to a GET RESPONSE which it had nothing left for
		for (CardReader cardReader : CardReader.values()) {
			for (int speculativeGetResponses = 1; speculativeGetResponses <= 2; speculativeGetResponses++) {
				assertSignsAfterNothingLeft(cardReader, norwayPrototype1().build(), "6883", speculativeGetResponses, MTB_IN_ONE_RESPONSE);
				assertSignsAfterNothingLeft(cardReader, fidesmo().build(), "6D00", speculativeGetResponses, MTB_IN_ONE_RESPONSE);
				assertSignsAfterNothingLeft(cardReader, samtrafiken().build(), "6F00", speculativeGetResponses, MTB_IN_TWO_RESPONSES);
			}
		}
	}

	private static void assertSignsAfterNothingLeft(CardReader cardReader, EmulatedMts7Card card, String nothingLeft, int speculativeGetResponses,
			List<String> oneAtATime) throws Exception {
		Mts7ApduExchanges exchanges = factory(speculativeGetResponses)
				.createCard(cardReader.over(answeringNothingLeftWith(hexStringToByteArray(nothingLeft), card)), select(card));

		// the card was sent all of them, and what it had nothing left for is not among the exchanges
		assertEquals(speculativeGetResponses, count("GET RESPONSE", names(card.getCommands())));
		assertThat(names(card.getCommands())).containsOnlyOnce("SELECT", "INTERNAL AUTHENTICATE");
		assertThat(names(exchanges)).containsExactlyElementsOf(withSelect(oneAtATime));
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

		for (CardReader cardReader : CardReader.values()) {
			// it is not sent one
			assertVerified(new Mts7BulkApduExchangesFactory(new Random(3)).createCard(cardReader.over(notSigning), notSigning.transceive(SELECT)));

			// not solved: if it is, it answers as a card which does not sign at all, so it is blamed
			UnexpectedCardResponseException e = assertThrows(UnexpectedCardResponseException.class,
					() -> factory(1).createCard(cardReader.over(notSigning), notSigning.transceive(SELECT)));
			assertEquals("INTERNAL AUTHENTICATE", name(e.getCommand()));
		}
	}

	@Test
	public void testSelectApplicationIsNotSentAgain() throws Exception {
		EmulatedMts7Card card = norwayPrototype1().build();

		read(card, new Messages(card));

		assertEquals(1, count("SELECT", names(card.getCommands())));
	}

	@Test
	public void testSelectApplicationIsInTheMessageIfItHasNotBeenSent() throws Exception {
		EmulatedMts7Card card = norwayPrototype1().build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3)).createCard(messages, null);

		assertEquals(1, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("SELECT", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertThat(messages.expected(0)).containsExactly(0x9000, 0x9000, null);
		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testApplicationRelatedDataIsInTheMessageIfTheSelectApplicationResponseHasNone() throws Exception {
		EmulatedMts7Card card = norwayPrototype1().withSelectApplication(select -> select.empty()).build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = read(card, messages);

		assertEquals(1, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("GET DATA 6E", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertThat(messages.expected(0)).containsExactly(0x9000, 0x9000, null);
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
		assertEquals(2, count("INTERNAL AUTHENTICATE", names(card.getCommands())));
		assertVerified(exchanges);
	}

	@Test
	public void testBiggerMtbsAreReadWithOneSignature() throws Exception {
		// bigger than those of the cards seen so far, as some foreign cards will have: an RSA key or signature is 256 bytes, where one for EC is 64
		EmulatedMts7CardIssuer rsaIssuer = EmulatedMts7CardIssuer.rsa(10, "10:1");
		KeyPair rsaKeyPair = EmulatedMts7CardIssuer.generateRsaKeyPair();

		// up to 512 bytes, if either the card or the issuer has an RSA key
		assertReadWithOneSignature(EmulatedMts7Card.newBuilder(issuer10).withKeyPair(rsaKeyPair), 2);
		assertReadWithOneSignature(EmulatedMts7Card.newBuilder(rsaIssuer), 2);
		// up to 768 bytes, if both do
		assertReadWithOneSignature(EmulatedMts7Card.newBuilder(rsaIssuer).withKeyPair(rsaKeyPair), 3);
	}

	private static void assertReadWithOneSignature(EmulatedMts7Card.Builder builder, int responses) throws Exception {
		// at most 256 bytes in each response
		EmulatedMts7Card pristine = builder.asSamtrafikenCard().build();
		for (int speculativeGetResponses = 0; speculativeGetResponses < responses; speculativeGetResponses++) {
			EmulatedMts7Card card = pristine.copy();
			Messages messages = new Messages(card);

			Mts7ApduExchanges exchanges = factory(speculativeGetResponses).createCard(messages, select(card));

			// one more for each response which there is no GET RESPONSE for
			assertEquals(responses - speculativeGetResponses, messages.messages.size());
			assertEquals(responses - 1, count("GET RESPONSE", names(exchanges)));
			// and the card is sent what it is sent when it is read one command at a time
			assertThat(names(card.getCommands())).containsExactlyElementsOf(names(exchanges)).containsOnlyOnce("SELECT", "INTERNAL AUTHENTICATE");
			assertVerified(exchanges);
		}
	}

	@Test
	public void testCardWhichSaysInTheMessageThatItReturnsLongerResponsesIsReadWithAShortLe() throws Exception {
		// The reader supports extended length, and the card says that it does in the response to a command of the message, which is SELECT or GET DATA. It has
		// been asked for its MTB by then, with a short Le, and the read goes on with that: the card is not read again, and signs once.
		EmulatedMts7CardIssuer rsaIssuer = EmulatedMts7CardIssuer.rsa(10, "10:1");

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(rsaIssuer).build();
		assertReadInTwoMessagesWithAShortLe(card, null, "SELECT", "GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");

		EmulatedMts7Card withoutData = EmulatedMts7Card.newBuilder(rsaIssuer).withSelectApplication(select -> select.empty()).build();
		assertReadInTwoMessagesWithAShortLe(withoutData, select(withoutData), "SELECT", "GET DATA 6E", "GET NEXT DATA", "GET RESPONSE",
				"INTERNAL AUTHENTICATE");
	}

	private static void assertReadInTwoMessagesWithAShortLe(EmulatedMts7Card card, byte[] selectApplicationResponse, String... expected) throws Exception {
		Messages messages = new Messages(Mts7BulkExchange.withExtendedLength(Mts7BulkExchange.over(card), true));

		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3)).createCard(messages, selectApplicationResponse);

		// the second has the GET RESPONSE
		assertEquals(2, messages.messages.size());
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
	public void testSelectApplicationInPartsGoesOnWithWhatWasPlanned() throws Exception {
		// SELECT is in the message, and is answered in two parts. The next message has the GET RESPONSE for the second, and all of what was planned after
		// SELECT, also the GET RESPONSE for the MTB, which is 256 bytes and 2 more.
		EmulatedMts7Card card = samtrafiken().withSelectApplication(select -> select.inParts(32)).build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = factory(1).createCard(messages, null);

		assertEquals(2, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("SELECT", "GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertThat(messages.names(1)).containsExactly("GET RESPONSE", "GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		// GET NEXT DATA cuts off what there is more of the response to SELECT
		assertThat(messages.expected(1)).containsExactly(0x9000, null, 0x9000, null);
		// not read again, and one signature
		assertThat(names(card.getCommands())).containsExactly("SELECT", "GET RESPONSE", "GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertThat(names(exchanges)).containsExactlyElementsOf(names(card.getCommands()));
		assertVerified(exchanges);
	}

	@Test
	public void testSelectApplicationInManyPartsTakesAMessageForEach() throws Exception {
		EmulatedMts7Card card = norwayPrototype1().withSelectApplication(select -> select.inParts(10)).build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3)).createCard(messages, null);

		// the last of them has the rest of the read
		assertEquals(1 + count("GET RESPONSE", names(exchanges)), messages.messages.size());
		assertThat(messages.messages.size()).isGreaterThan(3);
		assertThat(messages.names(messages.messages.size() - 1)).containsExactly("GET RESPONSE", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		// not read again, and one signature
		assertThat(names(card.getCommands())).containsExactlyElementsOf(names(exchanges)).containsOnlyOnce("SELECT", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testApplicationRelatedDataInPartsGoesOnWithWhatWasPlanned() throws Exception {
		// as for SELECT, for the GET DATA which is first in the message if the select application response has no application-related data
		EmulatedMts7Card card = samtrafiken().withSelectApplication(select -> select.empty()).withGetApplicationRelatedData(data -> data.inParts(32)).build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = factory(1).createCard(messages, select(card));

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
		for (int speculativeGetResponses = 0; speculativeGetResponses <= 2; speculativeGetResponses++) {
			EmulatedMts7Card card = norwayPrototype1().build();
			Messages messages = new Messages(card);
			byte[] select = select(card);
			// the MTB has been returned already, so the card has no next
			card.transceive(hexStringToByteArray("00CC7F2100"));
			Mts7BulkApduExchangesFactory factory = factory(speculativeGetResponses);

			UnexpectedCardResponseException e = assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(messages, select));

			assertArrayEquals(new byte[] { 0x6A, (byte) 0x88 }, e.getResponse());
			assertEquals(1, messages.messages.size());
			assertThat(names(card.getCommands())).doesNotContain("INTERNAL AUTHENTICATE");
		}
	}

	@Test
	public void testCardIsNotAskedToSignIfItSaysThatThereIsMoreAndThenDoesNotReturnIt() throws Exception {
		for (int speculativeGetResponses = 0; speculativeGetResponses <= 2; speculativeGetResponses++) {
			// with a status word which another card answers to a GET RESPONSE which it has nothing left for: here, it is that the rest of the MTB is missing
			EmulatedMts7Card card = samtrafiken().build();
			Mts7Exchange notReturningTheRest = command -> {
				if ((command[1] & 0xFF) == 0xC0) {
					// not sent to the card
					return new byte[] { 0x68, (byte) 0x83 };
				}
				return card.transceive(command);
			};
			Messages messages = new Messages(Mts7BulkExchange.over(notReturningTheRest));
			Mts7BulkApduExchangesFactory factory = factory(speculativeGetResponses);

			UnexpectedCardResponseException e = assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(messages, select(card)));

			assertEquals("GET RESPONSE", name(e.getCommand()));
			assertEquals(speculativeGetResponses == 0 ? 2 : 1, messages.messages.size());
			assertThat(names(card.getCommands())).containsExactly("SELECT", "GET NEXT DATA");
		}
	}

	@Test
	public void testSelectApplicationWhichFailedIsNotFollowedByCommands() throws Exception {
		EmulatedMts7Card card = norwayPrototype1().build();
		Messages messages = new Messages(Mts7BulkExchange.withExtendedLength(Mts7BulkExchange.over(card), true));
		Mts7BulkApduExchangesFactory factory = new Mts7BulkApduExchangesFactory(new Random(3));

		assertThrows(UnableToSelectApplicationException.class, () -> factory.createCard(messages, new byte[] { 0x6A, (byte) 0x82 }));
		// nor is a response without a status word
		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(messages, new byte[] { (byte) 0x90 }));
		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(messages, new byte[0]));

		assertEquals(0, messages.messages.size());
		assertEquals(0, card.getCommands().size());
	}

	@Test
	public void testSelectApplicationInTheMessageWhichFailsIsNotFollowedByCommands() throws Exception {
		List<byte[]> commands = new ArrayList<>();
		Mts7Exchange notFound = command -> {
			commands.add(command);
			return new byte[] { 0x6A, (byte) 0x82 };
		};
		Messages messages = new Messages(Mts7BulkExchange.over(notFound));

		assertThrows(UnableToSelectApplicationException.class, () -> new Mts7BulkApduExchangesFactory(new Random(3)).createCard(messages, null));

		assertEquals(1, messages.messages.size());
		assertThat(names(commands)).containsExactly("SELECT");
	}

	@Test
	public void testResponseWhichTheCardReaderDoesNotReturnReadsTheCardAgain() throws Exception {
		// as null, as no response, or as an empty one, which is how a card reader can say that the response is not as expected
		List<UnaryOperator<List<byte[]>>> answers = Arrays.asList(responses -> Collections.singletonList(null), responses -> Collections.emptyList(),
				responses -> Collections.singletonList(new byte[0]), responses -> Arrays.asList(null, null));

		for (UnaryOperator<List<byte[]>> answer : answers) {
			EmulatedMts7Card card = samtrafiken().build();
			Mts7BulkExchange over = Mts7BulkExchange.over(card);
			Messages messages = new Messages((Mts7BulkExchange) commands -> {
				List<byte[]> responses = over.transceive(commands);
				// GET NEXT DATA, with more to return
				return commands.size() > 1 ? answer.apply(responses) : responses;
			});

			Mts7ApduExchanges exchanges = read(card, messages);

			// the MTB is not returned again unless the application is selected again
			assertThat(names(card.getCommands())).containsExactly("SELECT", "GET NEXT DATA", "SELECT", "GET NEXT DATA", "GET RESPONSE",
					"INTERNAL AUTHENTICATE");
			assertThat(names(exchanges)).containsExactlyElementsOf(withSelect(MTB_IN_TWO_RESPONSES));
			assertEquals(1 + 4, messages.messages.size());
			// there is no expected status in the second read, so the card reader has no reason not to return a response
			for (int i = 1; i < messages.messages.size(); i++) {
				assertThat(messages.expected(i)).containsExactly((Integer) null);
			}
			assertVerified(exchanges);
		}
	}

	@Test
	public void testResponseWhichTheCardReaderDoesNotReturnAndIsNotNeeded() throws Exception {
		// to the GET RESPONSE of a card which had nothing left to return: the card reader stopped there, and the read goes on with INTERNAL AUTHENTICATE
		EmulatedMts7Card card = norwayPrototype1().build();
		Messages messages = new Messages(CardReader.STOPS_AND_LEAVES_OUT_THE_RESPONSE.over(card));

		Mts7ApduExchanges exchanges = factory(1).createCard(messages, select(card));

		assertEquals(2, messages.messages.size());
		assertThat(messages.names(1)).containsExactly("INTERNAL AUTHENTICATE");
		assertThat(names(card.getCommands())).containsExactly("SELECT", "GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertThat(names(exchanges)).containsExactlyElementsOf(withSelect(MTB_IN_ONE_RESPONSE));
		assertVerified(exchanges);
	}

	@Test
	public void testCardReaderWhichStopsWhereItIsNotToReadsTheCardAgain() throws Exception {
		// at the first response, which has no expected status, as there is a GET RESPONSE after it. It is not known whether that was sent
		for (EmulatedMts7Card card : Arrays.asList(samtrafiken().build(), norwayPrototype1().build())) {
			Messages messages = new Messages((Mts7BulkExchange) commands -> Collections.singletonList(card.transceive(commands.get(0).getCommand())));

			Mts7ApduExchanges exchanges = factory(1).createCard(messages, select(card));

			assertEquals(1, count("INTERNAL AUTHENTICATE", names(card.getCommands())));
			assertVerified(exchanges);
		}
	}

	@Test
	public void testMtbInMoreResponsesTakesAMessageForEachWithoutGetResponsesInTheFirst() throws Exception {
		// 100 bytes of the MTB, 100 and 42: the card reader stops at each which is not the last, so INTERNAL AUTHENTICATE does not cut off the rest
		for (int speculativeGetResponses = 0; speculativeGetResponses <= 2; speculativeGetResponses++) {
			EmulatedMts7Card card = norwayPrototype1().withGetMobileTicketBundle(bundle -> bundle.inParts(100)).build();
			Messages messages = new Messages(card);

			Mts7ApduExchanges exchanges = factory(speculativeGetResponses).createCard(messages, select(card));

			assertEquals(3 - speculativeGetResponses, messages.messages.size());
			for (int i = 1; i < messages.messages.size(); i++) {
				// the read goes on with the GET RESPONSE which was not planned, and what was planned after it
				assertThat(messages.names(i)).containsExactly("GET RESPONSE", "INTERNAL AUTHENTICATE");
				assertThat(messages.expected(i)).containsExactly(0x9000, null);
			}
			assertThat(names(card.getCommands())).containsExactly("SELECT", "GET NEXT DATA", "GET RESPONSE", "GET RESPONSE", "INTERNAL AUTHENTICATE");
			assertThat(names(exchanges)).containsExactlyElementsOf(names(card.getCommands()));
			assertVerified(exchanges);
		}
	}

	@Test
	public void testCardReaderWhichSendsAllReadsACardWithALongerMtbAgain() throws Exception {
		// INTERNAL AUTHENTICATE is sent before the card has returned all of its MTB: the card is not in the state which the sequential read needs, so it is
		// read again from SELECT, one command at a time
		EmulatedMts7Card card = samtrafiken().build();
		Messages messages = new Messages(CardReader.SENDS_ALL.over(card));

		Mts7ApduExchanges exchanges = read(card, messages);

		assertThat(names(exchanges)).containsExactlyElementsOf(withSelect(MTB_IN_TWO_RESPONSES));
		assertThat(names(card.getCommands())).containsExactly("SELECT", "GET NEXT DATA", "INTERNAL AUTHENTICATE", "SELECT", "GET NEXT DATA", "GET RESPONSE",
				"INTERNAL AUTHENTICATE");
		// the message, and each of the commands of the second read
		assertEquals(1 + 4, messages.messages.size());
		assertVerified(exchanges);
	}

	@Test
	public void testCardWhichRejectsExtendedLengthAfterSayingThatItSupportsIt() throws Exception {
		// the card says that it returns responses of 1000 bytes, and the reader supports extended length, so the message has GET NEXT DATA with an extended
		// Le, which the card rejects: the card reader stops, and the commands are sent as when they are read one at a time
		EmulatedMts7Card pristine = EmulatedMts7Card.newBuilder(issuer71).withExtendedLength(false).withExtendedLengthInformation(1000, 1000).build();
		EmulatedMts7Card card = pristine.copy();
		EmulatedMts7Card forOneAtATime = pristine.copy();
		Messages messages = new Messages(Mts7BulkExchange.withExtendedLength(Mts7BulkExchange.over(card), true));

		Mts7ApduExchanges exchanges = read(card, messages);
		Mts7ApduExchanges oneAtATime = new Mts7ApduExchangesFactory(new Random(3)).createCard(Mts7Exchange.withExtendedLength(forOneAtATime, true), null);

		assertEquals(2, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("GET NEXT DATA (extended)", "INTERNAL AUTHENTICATE");
		assertThat(messages.names(1)).containsExactly("GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA (extended)", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertThat(names(exchanges)).containsExactlyElementsOf(names(oneAtATime));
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
		// the card reader stops at the 6C F2, and the read goes on with the command which the factory sends again with that Le, and what was planned after it
		EmulatedMts7Card pristine = norwayPrototype1().build();
		EmulatedMts7Card card = pristine.copy();
		EmulatedMts7Card forOneAtATime = pristine.copy();
		Messages messages = new Messages(Mts7BulkExchange.over(askingForTheExactLe(card)));

		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3)).createCard(messages, select(card));
		Mts7ApduExchanges oneAtATime = new Mts7ApduExchangesFactory(new Random(3)).createCard(askingForTheExactLe(forOneAtATime), null);

		assertEquals(2, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertThat(messages.names(1)).containsExactly("GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertThat(messages.messages.get(1).get(0).getCommand()).isEqualTo(hexStringToByteArray("00CC7F21F2"));
		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertThat(names(exchanges)).containsExactlyElementsOf(names(oneAtATime));
		assertThat(exchanges.getExchanges().get(1).getResponse()).containsExactly(0x6C, 0xF2);
		assertVerified(exchanges);
	}

	@Test
	public void testCardWhichAsksForTheExactLeIsReadAgainIfThereIsAGetResponseInTheMessage() throws Exception {
		// The GET RESPONSE has no command before it which says that it is not to be sent, so the card has been sent it when the factory asks for GET NEXT DATA
		// again, which comes before it. The card is not asked to sign for it.
		EmulatedMts7Card card = norwayPrototype1().build();
		Messages messages = new Messages(Mts7BulkExchange.over(askingForTheExactLe(card)));

		Mts7ApduExchanges exchanges = factory(1).createCard(messages, select(card));

		// the message, and one for each command
		assertEquals(1 + 3, messages.messages.size());
		assertThat(names(card.getCommands())).containsOnlyOnce("INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testCardWhichSupportsExtendedLengthIsReadInOneMessageWithAnExtendedLe() throws Exception {
		// also if the MTB is more than 256 bytes, as with an issuer which has an RSA key
		for (EmulatedMts7CardIssuer issuer : Arrays.asList(issuer71, EmulatedMts7CardIssuer.rsa(10, "10:1"))) {
			EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
			Messages messages = new Messages(Mts7BulkExchange.withExtendedLength(Mts7BulkExchange.over(card), true));

			Mts7ApduExchanges exchanges = read(card, messages);

			assertEquals(1, messages.messages.size());
			assertThat(messages.names(0)).containsExactly("GET NEXT DATA (extended)", "INTERNAL AUTHENTICATE");
			assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA (extended)", "INTERNAL AUTHENTICATE");
			assertVerified(exchanges);
		}
	}

	@Test
	public void testRestOfTheSelectApplicationResponseIsInTheMessage() throws Exception {
		// the first part of the response is passed in, and there is one more
		for (CardReader cardReader : CardReader.values()) {
			EmulatedMts7Card card = norwayPrototype1().withSelectApplication(select -> select.inParts(32)).build();
			Messages messages = new Messages(cardReader.over(card));

			Mts7ApduExchanges exchanges = read(card, messages);

			assertEquals(1, messages.messages.size());
			assertThat(messages.names(0)).containsExactly("GET RESPONSE", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
			// GET NEXT DATA cuts off what there is more of the response
			assertThat(messages.expected(0)).containsExactly(0x9000, 0x9000, null);
			assertThat(names(card.getCommands())).containsExactly("SELECT", "GET RESPONSE", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
			assertThat(names(exchanges)).containsExactlyElementsOf(names(card.getCommands()));
			assertVerified(exchanges);
		}

		// there are two more, so the card reader stops at the first of them
		EmulatedMts7Card card = norwayPrototype1().withSelectApplication(select -> select.inParts(16)).build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = read(card, messages);

		assertEquals(2, messages.messages.size());
		assertThat(messages.names(1)).containsExactly("GET RESPONSE", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertThat(names(card.getCommands())).containsExactly("SELECT", "GET RESPONSE", "GET RESPONSE", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertThat(names(exchanges)).containsExactlyElementsOf(names(card.getCommands()));
		assertVerified(exchanges);
	}

	@Test
	public void testManyReadsWithOneInstance() throws Exception {
		Mts7BulkApduExchangesFactory factory = new Mts7BulkApduExchangesFactory();

		for (int i = 0; i < 3; i++) {
			for (EmulatedMts7Card card : Arrays.asList(norwayPrototype1().build(), samtrafiken().build())) {
				Messages messages = new Messages(card);

				Mts7ApduExchanges exchanges = factory.createCard(messages, select(card));

				assertEquals(names(exchanges).contains("GET RESPONSE") ? 2 : 1, messages.messages.size());
				assertVerified(exchanges);
			}
		}
	}

	@Test
	public void testTransportWhichDoesNotAnswerOrAnswersWithMoreResponsesThanCommandsIsAnError() throws Exception {
		EmulatedMts7Card card = norwayPrototype1().build();
		byte[] select = select(card);

		IOException none = assertThrows(IOException.class, () -> new Mts7BulkApduExchangesFactory().createCard(commands -> null, select));
		assertThat(none).hasMessageContaining("at most 2 responses").hasMessageContaining("got none");
		IOException more = assertThrows(IOException.class,
				() -> new Mts7BulkApduExchangesFactory().createCard(commands -> Collections.nCopies(3, new byte[] { (byte) 0x90, 0x00 }), select));
		assertThat(more).hasMessageContaining("at most 2 responses").hasMessageContaining("got 3");
		// and when the card is read again, one command to a message
		IOException again = assertThrows(IOException.class,
				() -> new Mts7BulkApduExchangesFactory().createCard(commands -> commands.size() > 1 ? Collections.emptyList() : null, select));
		assertThat(again).hasMessageContaining("at most 1 responses").hasMessageContaining("got none");
	}

	@Test
	public void testMissingResponseIsBlamedOnTheReaderAsWhenReadOneCommandAtATime() throws Exception {
		// to each of the commands, of which the first is GET NEXT DATA
		for (int ins : new int[] { 0xCC, 0xC0, 0x88 }) {
			for (int speculativeGetResponses = 0; speculativeGetResponses <= 1; speculativeGetResponses++) {
				EmulatedMts7Card pristine = samtrafiken().build();
				EmulatedMts7Card card = pristine.copy();
				EmulatedMts7Card forOneAtATime = pristine.copy();
				Mts7BulkApduExchangesFactory factory = factory(speculativeGetResponses);

				assertThrows(MalformedCardResponseException.class,
						() -> factory.createCard(Mts7BulkExchange.over(command -> (command[1] & 0xFF) == ins ? null : card.transceive(command)), select(card)));
				assertThrows(MalformedCardResponseException.class, () -> new Mts7ApduExchangesFactory(new Random(3))
						.createCard(command -> (command[1] & 0xFF) == ins ? null : forOneAtATime.transceive(command), null));
			}
		}
		// and if there is no response at all, rather than null
		EmulatedMts7Card card = norwayPrototype1().build();
		assertThrows(MalformedCardResponseException.class,
				() -> new Mts7BulkApduExchangesFactory(new Random(3)).createCard(commands -> Collections.emptyList(), select(card)));
	}

	@Test
	public void testResponseWithoutAStatusWordIsBlamedOnTheCardAsWhenReadOneCommandAtATime() throws Exception {
		// the card answers so, and the card reader returns it, so it is not that it leaves out the response
		for (byte[] response : new byte[][] { new byte[0], new byte[] { (byte) 0x90 } }) {
			for (int ins : new int[] { 0xCC, 0xC0, 0x88 }) {
				EmulatedMts7Card card = samtrafiken().build();

				UnexpectedCardResponseException e = assertThrows(UnexpectedCardResponseException.class, () -> new Mts7BulkApduExchangesFactory(new Random(3))
						.createCard(Mts7BulkExchange.over(command -> (command[1] & 0xFF) == ins ? response : card.transceive(command)), select(card)));

				assertEquals(ins, e.getCommand()[1] & 0xFF);
				assertArrayEquals(response, e.getResponse());
			}
		}
	}

	@Test
	public void testTransportWhichChangesTheCommandsWhichItIsGiven() throws Exception {
		// they are copies, so it changes neither the exchanges nor what is sent in the next read
		EmulatedMts7Card pristine = samtrafiken().build();
		for (CardReader cardReader : CardReader.values()) {
			EmulatedMts7Card first = pristine.copy();
			EmulatedMts7Card second = pristine.copy();
			Mts7BulkExchange over = cardReader.over(first);
			Mts7BulkExchange changing = commands -> {
				List<Mts7BulkCommand> sent = new ArrayList<>();
				for (Mts7BulkCommand command : commands) {
					byte[] copy = command.getCommand().clone();
					sent.add(command.hasExpectedStatus() ? new Mts7BulkCommand(copy, command.getExpectedStatus()) : new Mts7BulkCommand(copy));
					Arrays.fill(command.getCommand(), (byte) 0xFF);
				}
				return over.transceive(sent);
			};

			Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3)).createCard(changing, null);

			assertThat(names(exchanges)).containsExactlyElementsOf(withSelect(MTB_IN_TWO_RESPONSES));
			assertVerified(exchanges);
			assertVerified(new Mts7BulkApduExchangesFactory(new Random(3)).createCard(Mts7BulkExchange.over(second), null));
			assertThat(names(second.getCommands())).containsExactlyElementsOf(withSelect(MTB_IN_TWO_RESPONSES));
		}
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
	public void testCardWhichRejectsAnExtendedGetResponseGoesOnWithAShortOne() throws Exception {
		EmulatedMts7Card pristine = EmulatedMts7Card.newBuilder(issuer71).withGetMobileTicketBundle(bundle -> bundle.inParts(60)).build();
		for (int speculativeGetResponses = 0; speculativeGetResponses <= 3; speculativeGetResponses++) {
			EmulatedMts7Card card = pristine.copy();
			EmulatedMts7Card forOneAtATime = pristine.copy();
			Messages messages = new Messages(Mts7BulkExchange.withExtendedLength(Mts7BulkExchange.over(rejectingAnExtendedGetResponse(card)), true));

			Mts7ApduExchanges exchanges = factory(speculativeGetResponses).createCard(messages, select(card));
			Mts7ApduExchanges oneAtATime = new Mts7ApduExchangesFactory(new Random(3))
					.createCard(Mts7Exchange.withExtendedLength(rejectingAnExtendedGetResponse(forOneAtATime), true), null);

			assertThat(names(exchanges)).containsExactlyElementsOf(names(oneAtATime)).contains("GET RESPONSE (extended)", "GET RESPONSE");
			assertEquals(1, count("INTERNAL AUTHENTICATE", names(card.getCommands())));
			// if there are more in the message, they are sent before the short one which the factory asks for, so the card is read again
			assertEquals(speculativeGetResponses <= 1 ? 1 : 2, count("SELECT", names(card.getCommands())));
			assertVerified(exchanges);
		}
	}

	@Test
	public void testCardWhichRejectsAnExtendedLeForGetNextDataAndGetResponseIsNotReadAgain() throws Exception {
		// the message which is rejected, one for GET NEXT DATA, and one for each of the four responses which are left
		assertNotReadAgainIfAnExtendedLeIsRejectedForGetNextDataAndGetResponse(new Mts7BulkApduExchangesFactory(new Random(3)), 1 + 1 + 4);
	}

	@Test
	public void testNegativeNumberOfGetResponses() {
		assertThrows(IllegalArgumentException.class, () -> new Mts7BulkApduExchangesFactory(new Random(), -1));
	}
}
