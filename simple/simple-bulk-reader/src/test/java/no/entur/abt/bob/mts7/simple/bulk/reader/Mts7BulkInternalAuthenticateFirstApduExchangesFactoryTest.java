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

	@Test
	public void testSameExchangesAsReadingOneCommandAtATime() throws Exception {
		// sent before the MTB, but the sequential factory asks for it last, and the exchanges are in the order in which it asks
		assertSameExchangesAsReadingOneCommandAtATime(() -> new Mts7BulkInternalAuthenticateFirstApduExchangesFactory(new Random(3), 1));
	}

	private static Mts7BulkInternalAuthenticateFirstApduExchangesFactory factory() {
		return new Mts7BulkInternalAuthenticateFirstApduExchangesFactory(new Random(3), 1);
	}

	private static final List<String> FIRST_THEN_THE_MTB = Arrays.asList("INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE");

	@Test
	public void testEachCardSeenSoFarIsReadInOneMessage() throws Exception {
		List<EmulatedMts7Card.Builder> builders = Arrays.asList(samtrafiken(), fidesmo(), norwayPrototype1());
		List<List<String>> oneAtATime = Arrays.asList(MTB_IN_TWO_RESPONSES, MTB_IN_ONE_RESPONSE, MTB_IN_ONE_RESPONSE);
		// the card is sent the GET RESPONSE of the message only if it said that there is more
		List<List<String>> sentToTheCard = Arrays.asList(Arrays.asList("SELECT", "INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE"),
				Arrays.asList("SELECT", "INTERNAL AUTHENTICATE", "GET NEXT DATA"), Arrays.asList("SELECT", "INTERNAL AUTHENTICATE", "GET NEXT DATA"));

		for (int i = 0; i < builders.size(); i++) {
			EmulatedMts7Card card = builders.get(i).build();
			Messages messages = new Messages(card);

			Mts7ApduExchanges exchanges = factory().createCard(messages, select(card));

			assertEquals(1, messages.messages.size(), "messages for card " + i);
			assertThat(messages.names(0)).as("card " + i).containsExactlyElementsOf(FIRST_THEN_THE_MTB);
			assertThat(names(card.getCommands())).as("card " + i).containsExactlyElementsOf(sentToTheCard.get(i));
			// and the exchanges are in the order of reading it one command at a time, with INTERNAL AUTHENTICATE last
			assertThat(names(exchanges)).as("card " + i).containsExactlyElementsOf(withSelect(oneAtATime.get(i)));
			assertVerified(exchanges);
		}
	}

	@Test
	public void testTheMessage() throws Exception {
		EmulatedMts7Card card = fidesmo().build();
		Messages messages = new Messages(card);

		factory().createCard(messages, select(card));

		List<Mts7BulkInstruction> message = messages.messages.get(0);
		assertEquals(3, message.size());
		// the challenge of the read, and no check of the status word: nothing is held back for it
		assertThat(message.get(0).getCommand()).startsWith(hexStringToByteArray("0088000020")).hasSize(5 + 32 + 1);
		assertThat(message.get(0).getAccept()).isEmpty();
		// the GET RESPONSE is for a card which says that there is more: nothing else lets the message go on
		assertEquals(Mts7BulkInstruction.of(hexStringToByteArray("00CC7F2100"), "61XX"), message.get(1));
		// the last, and there is nothing to be sent after it
		assertEquals(Mts7BulkInstruction.of(hexStringToByteArray("00C0000000")), message.get(2));
	}

	@Test
	public void testGetResponseIsSentIfTheCommandBeforeItSaidThatThereIsMore() throws Exception {
		EmulatedMts7Card card = samtrafiken().build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = new Mts7BulkInternalAuthenticateFirstApduExchangesFactory(new Random(3), 3).createCard(messages, select(card));

		List<Mts7BulkInstruction> message = messages.messages.get(0);
		assertEquals(5, message.size());
		// only 61xx goes on, not the statuses which a card has been seen to answer with when there is nothing left, nor 9000, which is the end of the MTB
		for (int i = 1; i < 4; i++) {
			assertThat(message.get(i).getAccept()).as("accept of " + i).containsExactly("61XX");
		}
		assertThat(message.get(4).getAccept()).isEmpty();
		// the card is sent the first GET RESPONSE, which returns the rest of its MTB, and no more
		assertThat(names(card.getCommands())).containsExactly("SELECT", "INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE");
		assertVerified(exchanges);
	}

	@Test
	public void testGetResponseIsNotSentToACardWhichReturnedAllOfItsMtb() throws Exception {
		// as testStatusOfGetResponseWhichIsNotKnownTakesAnotherMessage, where the GET RESPONSE has to be sent to such a card for INTERNAL AUTHENTICATE to be
		EmulatedMts7Card card = norwayPrototype1().build();
		Mts7Exchange failing = command -> {
			if ((command[1] & 0xFF) == 0xC0) {
				throw new AssertionError("The card is not to be sent GET RESPONSE");
			}
			return card.transceive(command);
		};
		Messages messages = new Messages(Mts7BulkExchange.over(failing));

		Mts7ApduExchanges exchanges = factory().createCard(messages, select(card));

		assertEquals(1, messages.messages.size());
		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testGoesAfterSelectApplicationAndTheApplicationRelatedData() throws Exception {
		EmulatedMts7Card notSelected = norwayPrototype1().build();
		Messages forSelect = new Messages(notSelected);
		Mts7ApduExchanges exchanges = factory().createCard(forSelect, null);

		assertEquals(1, forSelect.messages.size());
		assertThat(forSelect.names(0)).containsExactly("SELECT", "INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE");
		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);

		// the select application response has no application-related data
		EmulatedMts7Card card = norwayPrototype1().withSelectApplication(select -> select.empty()).build();
		Messages forApplicationRelatedData = new Messages(card);
		exchanges = factory().createCard(forApplicationRelatedData, select(card));

		assertEquals(1, forApplicationRelatedData.messages.size());
		assertThat(forApplicationRelatedData.names(0)).containsExactly("GET DATA 6E", "INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE");
		assertThat(names(exchanges)).containsExactly("SELECT", "GET DATA 6E", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testMtbInMoreResponsesThanThereAreGetResponsesTakesOneMoreMessageWithGetResponsesOnly() throws Exception {
		// 100 bytes of the MTB, 100 and 42: the card has been asked to sign, so what is left to ask for is the GET RESPONSE, and nothing but GET RESPONSE is sent
		EmulatedMts7Card card = norwayPrototype1().withGetMobileTicketBundle(bundle -> bundle.inParts(100)).build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = factory().createCard(messages, select(card));

		assertEquals(2, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE");
		// the GET RESPONSE which was not planned, and one more in case the card says that there is more, which it did not
		assertThat(messages.names(1)).containsExactly("GET RESPONSE", "GET RESPONSE");
		assertThat(messages.messages.get(1).get(0).getAccept()).containsExactly("61XX");
		assertThat(names(card.getCommands())).containsExactly("SELECT", "INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE", "GET RESPONSE");
		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA", "GET RESPONSE", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testMoreGetResponsesInTheMessageForAMtbInMoreResponses() throws Exception {
		EmulatedMts7Card card = norwayPrototype1().withGetMobileTicketBundle(bundle -> bundle.inParts(100)).build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = new Mts7BulkInternalAuthenticateFirstApduExchangesFactory(new Random(3), 2).createCard(messages, select(card));

		assertEquals(1, messages.messages.size());
		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA", "GET RESPONSE", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testWithoutGetResponsesInTheMessageAMtbInTwoResponsesTakesAnotherMessage() throws Exception {
		EmulatedMts7Card card = samtrafiken().build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = new Mts7BulkInternalAuthenticateFirstApduExchangesFactory(new Random(3), 0).createCard(messages, select(card));

		assertEquals(2, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("INTERNAL AUTHENTICATE", "GET NEXT DATA");
		assertThat(messages.names(1)).containsExactly("GET RESPONSE");
		assertVerified(exchanges);
	}

	@Test
	public void testCardWhichAsksForTheExactLeIsReadInTwoMessagesWithoutInternalAuthenticateInTheSecond() throws Exception {
		EmulatedMts7Card pristine = norwayPrototype1().build();
		EmulatedMts7Card card = pristine.copy();
		EmulatedMts7Card forOneAtATime = pristine.copy();
		Messages messages = new Messages(Mts7BulkExchange.over(askingForTheExactLe(card)));

		Mts7ApduExchanges exchanges = factory().createCard(messages, select(card));
		Mts7ApduExchanges oneAtATime = new Mts7ApduExchangesFactory(new Random(3)).createCard(askingForTheExactLe(forOneAtATime), null);

		assertEquals(2, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE");
		assertThat(messages.names(1)).containsExactly("GET NEXT DATA", "GET RESPONSE");
		assertThat(messages.messages.get(1).get(0).getCommand()).isEqualTo(hexStringToByteArray("00CC7F21F2"));
		assertThat(names(exchanges)).containsExactlyElementsOf(names(oneAtATime));
		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testCardWhichRejectsExtendedLengthTakesTwoMessages() throws Exception {
		// as testCardWhichRejectsExtendedLengthAfterSayingThatItSupportsIt, but INTERNAL AUTHENTICATE has been sent, so GET NEXT DATA is alone in the second
		EmulatedMts7Card pristine = EmulatedMts7Card.newBuilder(issuer71).withExtendedLength(false).withExtendedLengthInformation(1000, 1000).build();
		EmulatedMts7Card card = pristine.copy();
		EmulatedMts7Card forOneAtATime = pristine.copy();
		Messages messages = new Messages(Mts7BulkExchange.withExtendedLength(Mts7BulkExchange.over(card), true));

		Mts7ApduExchanges exchanges = factory().createCard(messages, select(card));
		Mts7ApduExchanges oneAtATime = new Mts7ApduExchangesFactory(new Random(3)).createCard(Mts7Exchange.withExtendedLength(forOneAtATime, true), null);

		assertEquals(2, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("INTERNAL AUTHENTICATE", "GET NEXT DATA (extended)", "GET RESPONSE (extended)");
		assertThat(messages.names(1)).containsExactly("GET NEXT DATA");
		assertThat(names(exchanges)).containsExactlyElementsOf(names(oneAtATime));
		assertVerified(exchanges);
	}

	@Test
	public void testTransportWhichDoesNotStopDoesNoHarmForAnMtbInMoreResponses() throws Exception {
		// the card is sent all of the messages, but nothing in them cuts off what the card has left to return, so there is nothing to read again
		EmulatedMts7Card card = norwayPrototype1().withGetMobileTicketBundle(bundle -> bundle.inParts(100)).build();
		Messages messages = new Messages((Mts7BulkExchange) instructions -> {
			List<byte[]> responses = new ArrayList<>();
			for (Mts7BulkInstruction instruction : instructions) {
				responses.add(card.transceive(instruction.getCommand()));
			}
			return responses;
		});

		Mts7ApduExchanges exchanges = factory().createCard(messages, select(card));

		assertEquals(2, messages.messages.size());
		// and the GET RESPONSE which was added to the second message, which the card is sent as the transport does not stop, and answers with an error
		assertThat(names(card.getCommands())).containsExactly("SELECT", "INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE", "GET RESPONSE", "GET RESPONSE");
		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA", "GET RESPONSE", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testTransportWhichDoesNotStopAfterACommandWhichTheFactoryAsksAgainReadsTheCardAgain() throws Exception {
		// GET NEXT DATA is answered with 6C F2, and the transport sends the GET RESPONSE after it: the factory asks for GET NEXT DATA again, which comes before it
		EmulatedMts7Card card = norwayPrototype1().build();
		Mts7Exchange asking = askingForTheExactLe(card);
		Messages messages = new Messages((Mts7BulkExchange) instructions -> {
			List<byte[]> responses = new ArrayList<>();
			for (Mts7BulkInstruction instruction : instructions) {
				responses.add(asking.transceive(instruction.getCommand()));
			}
			return responses;
		});

		Mts7ApduExchanges exchanges = factory().createCard(messages, select(card));

		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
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
		Mts7ApduExchanges exchanges = factory().createCard(messages, select);
		Mts7ApduExchanges oneAtATime = new Mts7ApduExchangesFactory(new Random(3)).createCard(forOneAtATime, null);

		// the message stops at the GET NEXT DATA which was rejected, and the card is read from SELECT, one command to a message, with INTERNAL AUTHENTICATE last
		assertEquals(1 + 3, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE");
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
				() -> factory().createCard(Mts7BulkExchange.over(noMtb), noMtb.transceive(SELECT)));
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
		// SELECT is not answered with success: the message stops, and INTERNAL AUTHENTICATE was not sent, so there is nothing to be read the other way
		List<byte[]> commands = new ArrayList<>();
		Messages messages = new Messages(Mts7BulkExchange.over(command -> {
			commands.add(command);
			return new byte[] { 0x6A, (byte) 0x82 };
		}));

		assertThrows(UnableToSelectApplicationException.class, () -> factory().createCard(messages, null));

		assertEquals(1, messages.messages.size());
		assertThat(names(commands)).containsExactly("SELECT");
	}

	@Test
	public void testSelectApplicationResponseInPartsIsReadOneCommandAtATime() throws Exception {
		EmulatedMts7Card card = norwayPrototype1().withSelectApplication(select -> select.inParts(16)).build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = factory().createCard(messages, select(card));

		assertThat(names(exchanges)).containsExactly("SELECT", "GET RESPONSE", "GET RESPONSE", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertEquals(4, messages.messages.size());
		assertVerified(exchanges);
	}

	@Test
	public void testSelectApplicationInManyPartsIsNotCutOffByInternalAuthenticate() throws Exception {
		// SELECT is in the message, and is answered in more parts than the GET RESPONSE commands of the next message are for: the last of them lets INTERNAL
		// AUTHENTICATE be sent only if the card has returned all of the response
		EmulatedMts7Card card = norwayPrototype1().withSelectApplication(select -> select.inParts(10)).build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = factory().createCard(messages, null);

		// not read again, and one signature
		assertThat(names(card.getCommands())).containsOnlyOnce("SELECT", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testMtbInMoreResponsesThanPlannedHasGetResponsesInTheContinuation() throws Exception {
		// 60 bytes of the MTB in each of four responses, and 2 in the fifth: the message has the first GET RESPONSE, and each message after it has one which was
		// not planned, and one more in case the card says that there is more
		EmulatedMts7Card pristine = norwayPrototype1().withGetMobileTicketBundle(bundle -> bundle.inParts(60)).build();
		EmulatedMts7Card card = pristine.copy();
		EmulatedMts7Card cardForDefault = pristine.copy();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = factory().createCard(messages, select(card));

		assertEquals(3, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE");
		assertThat(messages.names(1)).containsExactly("GET RESPONSE", "GET RESPONSE");
		assertThat(messages.names(2)).containsExactly("GET RESPONSE", "GET RESPONSE");
		// the card is sent what it said that there is more of, and nothing else
		assertThat(names(card.getCommands())).containsExactly("SELECT", "INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE", "GET RESPONSE", "GET RESPONSE",
				"GET RESPONSE");
		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA", "GET RESPONSE", "GET RESPONSE", "GET RESPONSE", "GET RESPONSE",
				"INTERNAL AUTHENTICATE");
		assertVerified(exchanges);

		// one more message than that by default, where each GET RESPONSE which was not planned is sent with INTERNAL AUTHENTICATE, which has to wait for the end
		Messages defaultMessages = new Messages(cardForDefault);
		read(cardForDefault, defaultMessages);
		assertEquals(4, defaultMessages.messages.size());
	}

	@Test
	public void testManyResponsesAreOneMessageForEachGetResponsesInTheMessage() throws Exception {
		// nine responses: the first message has the first four GET RESPONSE commands, and the second has the fifth and the four which come after it (the last of
		// which is not sent, as the card says that it has returned everything)
		EmulatedMts7Card pristine = norwayPrototype1().withGetMobileTicketBundle(bundle -> bundle.inParts(30)).build();
		EmulatedMts7Card card = pristine.copy();
		EmulatedMts7Card cardForDefault = pristine.copy();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = new Mts7BulkInternalAuthenticateFirstApduExchangesFactory(new Random(3), 4).createCard(messages, select(card));

		assertEquals(2, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE", "GET RESPONSE", "GET RESPONSE", "GET RESPONSE");
		assertThat(messages.names(1)).containsExactly("GET RESPONSE", "GET RESPONSE", "GET RESPONSE", "GET RESPONSE", "GET RESPONSE");
		assertEquals(8, names(card.getCommands()).stream().filter("GET RESPONSE"::equals).count());
		assertThat(names(exchanges)).hasSize(1 + 1 + 8 + 1);
		assertVerified(exchanges);

		// by default, each of the GET RESPONSE commands which are not planned is a message of its own
		Messages defaultMessages = new Messages(cardForDefault);
		new Mts7BulkApduExchangesFactory(new Random(3), 4).createCard(defaultMessages, select(cardForDefault));
		assertEquals(5, defaultMessages.messages.size());
	}

	@Test
	public void testNoGetResponsesAreAddedToOneWhichAskedForAnotherLe() throws Exception {
		// the first GET RESPONSE is answered with 6C 64: the sequential factory sends it again with that Le, which is not the one it sends for the next part, so
		// the GET RESPONSE after it is the one which is planned for that
		EmulatedMts7Card card = norwayPrototype1().withGetMobileTicketBundle(bundle -> bundle.inParts(100)).build();
		boolean[] asked = new boolean[1];
		Mts7Exchange askingForTheExactLeOfAGetResponse = command -> {
			if ((command[1] & 0xFF) == 0xC0 && !asked[0]) {
				asked[0] = true;
				return new byte[] { 0x6C, 0x64 };
			}
			return card.transceive(command);
		};
		Messages messages = new Messages(Mts7BulkExchange.over(askingForTheExactLeOfAGetResponse));

		Mts7ApduExchanges exchanges = factory().createCard(messages, select(card));

		assertEquals(3, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE");
		// with the Le which the card asked for, and nothing after it
		assertThat(messages.names(1)).containsExactly("GET RESPONSE");
		assertThat(messages.messages.get(1).get(0).getCommand()).isEqualTo(hexStringToByteArray("00C0000064"));
		assertThat(messages.names(2)).containsExactly("GET RESPONSE", "GET RESPONSE");
		assertVerified(exchanges);
	}

	@Test
	public void testCardWhichRejectsAnExtendedGetResponseIsAskedForTheShortOnesWhichTheFactoryGoesOnWith() throws Exception {
		// The factory sends the GET RESPONSE of the message, which the card rejects, and then goes on with a short Le for the parts: so does the GET RESPONSE which
		// is added to the message for the parts which were not planned
		EmulatedMts7Card pristine = EmulatedMts7Card.newBuilder(issuer71).withGetMobileTicketBundle(bundle -> bundle.inParts(60)).build();
		EmulatedMts7Card card = pristine.copy();
		EmulatedMts7Card forOneAtATime = pristine.copy();
		Messages messages = new Messages(Mts7BulkExchange.withExtendedLength(Mts7BulkExchange.over(rejectingAnExtendedGetResponse(card)), true));

		Mts7ApduExchanges exchanges = factory().createCard(messages, select(card));
		Mts7ApduExchanges oneAtATime = new Mts7ApduExchangesFactory(new Random(3))
				.createCard(Mts7Exchange.withExtendedLength(rejectingAnExtendedGetResponse(forOneAtATime), true), null);

		assertThat(names(exchanges)).containsExactlyElementsOf(names(oneAtATime));
		assertThat(names(exchanges)).contains("GET RESPONSE (extended)", "GET RESPONSE");
		assertEquals(3, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("INTERNAL AUTHENTICATE", "GET NEXT DATA (extended)", "GET RESPONSE (extended)");
		// short, as the factory goes on, and one more for each which was not planned
		assertThat(messages.names(1)).containsExactly("GET RESPONSE", "GET RESPONSE");
		assertThat(messages.names(2)).containsExactly("GET RESPONSE", "GET RESPONSE");
		assertThat(messages.messages.get(1).get(1).getCommand()).isEqualTo(hexStringToByteArray("00C0000000"));
		assertVerified(exchanges);
	}

	@Test
	public void testCardWhichRejectsAnExtendedGetResponseDoesNotGetTheOtherPlannedOnesAgain() throws Exception {
		// four GET RESPONSE commands are planned, with an extended Le, and the card rejects the first: the three which are left are for an Le which the factory
		// has left, so they are not sent. The second message has the short one which the factory asks for, and four more, of which the card is sent three, as
		// the message stops when it says that it has returned everything
		EmulatedMts7Card pristine = EmulatedMts7Card.newBuilder(issuer71).withGetMobileTicketBundle(bundle -> bundle.inParts(60)).build();
		EmulatedMts7Card card = pristine.copy();
		EmulatedMts7Card forOneAtATime = pristine.copy();
		Messages messages = new Messages(Mts7BulkExchange.withExtendedLength(Mts7BulkExchange.over(rejectingAnExtendedGetResponse(card)), true));

		Mts7ApduExchanges exchanges = new Mts7BulkInternalAuthenticateFirstApduExchangesFactory(new Random(3), 4).createCard(messages, select(card));
		Mts7ApduExchanges oneAtATime = new Mts7ApduExchangesFactory(new Random(3))
				.createCard(Mts7Exchange.withExtendedLength(rejectingAnExtendedGetResponse(forOneAtATime), true), null);

		// not read again from SELECT, and the card is not sent the ones which are left (the card does not see the one which was rejected)
		assertThat(names(card.getCommands())).containsExactly("SELECT", "INTERNAL AUTHENTICATE", "GET NEXT DATA (extended)", "GET RESPONSE", "GET RESPONSE", "GET RESPONSE",
				"GET RESPONSE");
		assertThat(names(exchanges)).containsExactlyElementsOf(names(oneAtATime));
		assertEquals(2, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("INTERNAL AUTHENTICATE", "GET NEXT DATA (extended)", "GET RESPONSE (extended)", "GET RESPONSE (extended)",
				"GET RESPONSE (extended)", "GET RESPONSE (extended)");
		assertThat(messages.names(1)).containsExactly("GET RESPONSE", "GET RESPONSE", "GET RESPONSE", "GET RESPONSE", "GET RESPONSE");
		assertVerified(exchanges);
	}

	@Test
	public void testCardWhichAsksForAnLeOf256InGetResponseDoesNotLoseAPartOfTheMtb() throws Exception {
		// 6C 00 to an extended Le: the factory sends that GET RESPONSE again with an Le of 256, which is that of every short one, and goes on with an
		// extended Le. The short ones which are sent with it get the next parts of the MTB, which the factory does not ask for: they are not to be left out as
		// if the card had nothing left when it was sent them.
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer71).withExtendedLengthInformation(1000, 1000)
				.withGetMobileTicketBundle(bundle -> bundle.inParts(60)).build();
		Mts7Exchange asking = command -> name(command).equals("GET RESPONSE (extended)") ? new byte[] { 0x6C, 0x00 } : card.transceive(command);
		Messages messages = new Messages(Mts7BulkExchange.withExtendedLength(Mts7BulkExchange.over(asking), true));

		assertVerified(new Mts7BulkInternalAuthenticateFirstApduExchangesFactory(new Random(3), 2).createCard(messages, select(card)));
	}

	@Test
	public void testCardWhichRejectsAnExtendedLeForGetNextDataAndGetResponseIsNotReadAgain() throws Exception {
		// the message which is rejected, one with the short GET NEXT DATA, and two with two GET RESPONSE commands each
		assertNotReadAgainIfAnExtendedLeIsRejectedForGetNextDataAndGetResponse(factory(), 4);
	}

	@Test
	public void testNegativeNumberOfGetResponses() {
		assertThrows(IllegalArgumentException.class, () -> new Mts7BulkInternalAuthenticateFirstApduExchangesFactory(new Random(), -1));
	}
}
