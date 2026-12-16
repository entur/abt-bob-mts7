package no.entur.abt.bob.mts7.simple.reader;

import static no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter.hexStringToByteArray;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Random;
import java.util.function.Supplier;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.api.apdu.CommandAPDU;
import no.entur.abt.bob.mts7.api.exception.UnableToSelectApplicationException;
import no.entur.abt.bob.mts7.api.exception.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.core.VerifyKeyPairMts7CardFactory;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchange;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;

/**
 * Reads the cards which are known (the emulated ones, which answer as the real ones did), in as few messages as possible, and gets the exchanges which
 * reading them one command at a time gets. See <code>docs/BULK_READ.md</code>.
 */

public class Mts7BulkApduExchangesFactoryTest {

	private static final byte[] SELECT = hexStringToByteArray("00A4040006A0000007810100");

	private static EmulatedMts7CardIssuer issuer10;
	private static EmulatedMts7CardIssuer issuer36;
	private static EmulatedMts7CardIssuer issuer71;

	@BeforeAll
	public static void createIssuers() throws Exception {
		issuer10 = EmulatedMts7CardIssuer.ec(10, "10:1");
		issuer36 = EmulatedMts7CardIssuer.ec(36, "h2");
		issuer71 = EmulatedMts7CardIssuer.ec(71, "mtb-prd-20261125");
	}

	// the cards seen so far, with the MTB which each had

	private static EmulatedMts7Card.Builder samtrafiken() {
		// 258 bytes: 256, and 2 more
		return EmulatedMts7Card.newBuilder(issuer10).withKeyId("10:1234567890123456789012345678").withSerial(0x175F96B61DL).withSignatureCounter(0x287)
				.asSamtrafikenCard();
	}

	private static EmulatedMts7Card.Builder fidesmo() {
		// 232 bytes
		return EmulatedMts7Card.newBuilder(issuer36).withSerial(0x0114C5C31EBBL).withSignatureCounter(1).asFidesmoCard();
	}

	private static EmulatedMts7Card.Builder norwayPrototype1() {
		// 242 bytes
		return EmulatedMts7Card.newBuilder(issuer71).withSerial(0xF165B70E6CB3L).withSignatureCounter(1).asNorwayPrototype1Card();
	}

	private static EmulatedMts7Card.Builder norwayPrototype1AsFirstIssued() {
		// 259 bytes: 256, and 3 more
		return EmulatedMts7Card.newBuilder(EmulatedMts7CardIssuer.ec(71, "prd-20261104")).withNotBefore("20261215T121555Z").withSerial(0x0AC8BE22EF32L)
				.withSignatureCounter(1).asNorwayPrototype1Card();
	}

	/** The messages which were sent, to a card. */

	private static final class Messages implements Mts7BulkExchange {

		private final Mts7BulkExchange delegate;
		private final List<List<Mts7BulkInstruction>> messages = new ArrayList<>();

		private Messages(Mts7BulkExchange delegate) {
			this.delegate = delegate;
		}

		private Messages(Mts7Exchange card) {
			this(Mts7BulkExchange.over(card));
		}

		@Override
		public List<byte[]> transceive(List<Mts7BulkInstruction> instructions) throws IOException {
			messages.add(new ArrayList<>(instructions));
			return delegate.transceive(instructions);
		}

		@Override
		public boolean isExtendedLengthSupported() {
			return delegate.isExtendedLengthSupported();
		}

		private List<String> names(int message) {
			List<String> names = new ArrayList<>();
			for (Mts7BulkInstruction instruction : messages.get(message)) {
				names.add(name(instruction.getCommand()));
			}
			return names;
		}
	}

	private static String name(byte[] command) {
		CommandAPDU apdu = new CommandAPDU(command);
		String extended = apdu.isExtendedLength() ? " (extended)" : "";
		switch (apdu.getINS()) {
		case 0xA4:
			return "SELECT";
		case 0xCA:
			return "GET DATA " + (apdu.getP2() == 0x6E ? "6E" : "7F21") + extended;
		case 0xCC:
			return "GET NEXT DATA" + extended;
		case 0xC0:
			return "GET RESPONSE" + extended;
		case 0x88:
			return "INTERNAL AUTHENTICATE";
		default:
			throw new IllegalArgumentException("Unexpected command");
		}
	}

	private static List<String> names(List<byte[]> commands) {
		List<String> names = new ArrayList<>();
		for (byte[] command : commands) {
			names.add(name(command));
		}
		return names;
	}

	private static List<String> names(Mts7ApduExchanges exchanges) {
		List<String> names = new ArrayList<>();
		for (Mts7ApduExchange exchange : exchanges.getExchanges()) {
			names.add(name(exchange.getCommand()));
		}
		return names;
	}

	private static byte[] select(EmulatedMts7Card card) throws IOException {
		// as the platform has done
		return card.transceive(SELECT);
	}

	private static Mts7ApduExchanges read(EmulatedMts7Card card, Messages messages) throws Exception {
		return new Mts7BulkApduExchangesFactory(new Random(3)).createCard(messages, select(card));
	}

	private static void assertVerified(Mts7ApduExchanges exchanges) throws Exception {
		Mts7Card verified = new VerifyKeyPairMts7CardFactory().create(exchanges);
		assertTrue(verified.isVerifiedPrivateKeyPresent());
	}

	// what each card is sent, in the order of reading it one command at a time, after SELECT, which has been done
	private static final List<String> MTB_IN_ONE_RESPONSE = Arrays.asList("GET NEXT DATA", "INTERNAL AUTHENTICATE");
	private static final List<String> MTB_IN_TWO_RESPONSES = Arrays.asList("GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");

	@Test
	public void testEachCardSeenSoFarIsReadInOneMessage() throws Exception {
		List<EmulatedMts7Card.Builder> builders = Arrays.asList(samtrafiken(), fidesmo(), norwayPrototype1(), norwayPrototype1AsFirstIssued());
		List<List<String>> oneAtATime = Arrays.asList(MTB_IN_TWO_RESPONSES, MTB_IN_ONE_RESPONSE, MTB_IN_ONE_RESPONSE, MTB_IN_TWO_RESPONSES);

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

	private static List<String> withSelect(List<String> commands) {
		List<String> all = new ArrayList<>();
		all.add("SELECT");
		all.addAll(commands);
		return all;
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
	public void testInternalAuthenticateFirstSameExchangesAsReadingOneCommandAtATime() throws Exception {
		// sent before the MTB, but the sequential factory asks for it last, and the exchanges are in the order in which it asks
		assertSameExchangesAsReadingOneCommandAtATime(() -> new Mts7BulkApduExchangesFactory(new Random(3), 1, true));
	}

	// a factory for each card, with the same challenge as when it is read one command at a time
	private void assertSameExchangesAsReadingOneCommandAtATime(Supplier<Mts7BulkApduExchangesFactory> factory) throws Exception {
		List<EmulatedMts7Card.Builder> builders = Arrays.asList(samtrafiken(), fidesmo(), norwayPrototype1(), norwayPrototype1AsFirstIssued());

		for (EmulatedMts7Card.Builder builder : builders) {
			EmulatedMts7Card pristine = builder.build();
			EmulatedMts7Card forBulk = pristine.copy();
			EmulatedMts7Card forOneAtATime = pristine.copy();

			Mts7ApduExchanges bulk = factory.get().createCard(new Messages(forBulk), select(forBulk));
			Mts7ApduExchanges oneAtATime = new Mts7ApduExchangesFactory(new Random(3)).createCard(forOneAtATime, null);

			assertEquals(oneAtATime.getExchanges().size(), bulk.getExchanges().size());
			for (int i = 0; i < bulk.getExchanges().size(); i++) {
				Mts7ApduExchange expected = oneAtATime.getExchanges().get(i);
				Mts7ApduExchange actual = bulk.getExchanges().get(i);
				assertArrayEquals(expected.getCommand(), actual.getCommand(), "command " + i);
				if (i > 0 && i < bulk.getExchanges().size() - 1) {
					assertArrayEquals(expected.getResponse(), actual.getResponse(), "response " + i);
				} else {
					// the select application response has the signature counter, which the copies of a card share, and the signature is not the same each time
					assertEquals(expected.getResponse().length, actual.getResponse().length);
					assertArrayEquals(Arrays.copyOfRange(expected.getResponse(), expected.getResponse().length - 2, expected.getResponse().length),
							Arrays.copyOfRange(actual.getResponse(), actual.getResponse().length - 2, actual.getResponse().length));
				}
			}
		}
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
		// the read goes on with GET NEXT DATA with a short Le, and what was planned after it, whose GET RESPONSE has the extended Le which the card rejects
		assertEquals(3, messages.messages.size());
		assertThat(messages.names(1)).containsExactly("GET NEXT DATA", "GET RESPONSE (extended)", "INTERNAL AUTHENTICATE");
		assertThat(messages.names(2)).containsExactly("INTERNAL AUTHENTICATE");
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

	/** A card which answers the first GET NEXT DATA with the exact Le which it asks for (6C F2: 242 bytes), as ISO/IEC 7816-4 allows. */

	private static Mts7Exchange askingForTheExactLe(EmulatedMts7Card card) {
		boolean[] asked = new boolean[1];
		return command -> {
			if ((command[1] & 0xFF) == 0xCC && !asked[0]) {
				asked[0] = true;
				return new byte[] { 0x6C, (byte) 0xF2 };
			}
			return card.transceive(command);
		};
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

	// ---- INTERNAL AUTHENTICATE first

	private static Mts7BulkApduExchangesFactory internalAuthenticateFirst() {
		return new Mts7BulkApduExchangesFactory(new Random(3), 1, true);
	}

	private static final List<String> FIRST_THEN_THE_MTB = Arrays.asList("INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE");

	@Test
	public void testInternalAuthenticateFirstEachCardSeenSoFarIsReadInOneMessage() throws Exception {
		List<EmulatedMts7Card.Builder> builders = Arrays.asList(samtrafiken(), fidesmo(), norwayPrototype1(), norwayPrototype1AsFirstIssued());
		List<List<String>> oneAtATime = Arrays.asList(MTB_IN_TWO_RESPONSES, MTB_IN_ONE_RESPONSE, MTB_IN_ONE_RESPONSE, MTB_IN_TWO_RESPONSES);
		// the card is sent the GET RESPONSE of the message only if it said that there is more
		List<List<String>> sentToTheCard = Arrays.asList(Arrays.asList("SELECT", "INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE"),
				Arrays.asList("SELECT", "INTERNAL AUTHENTICATE", "GET NEXT DATA"), Arrays.asList("SELECT", "INTERNAL AUTHENTICATE", "GET NEXT DATA"),
				Arrays.asList("SELECT", "INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE"));

		for (int i = 0; i < builders.size(); i++) {
			EmulatedMts7Card card = builders.get(i).build();
			Messages messages = new Messages(card);

			Mts7ApduExchanges exchanges = internalAuthenticateFirst().createCard(messages, select(card));

			assertEquals(1, messages.messages.size(), "messages for card " + i);
			assertThat(messages.names(0)).as("card " + i).containsExactlyElementsOf(FIRST_THEN_THE_MTB);
			assertThat(names(card.getCommands())).as("card " + i).containsExactlyElementsOf(sentToTheCard.get(i));
			// and the exchanges are in the order of reading it one command at a time, with INTERNAL AUTHENTICATE last
			assertThat(names(exchanges)).as("card " + i).containsExactlyElementsOf(withSelect(oneAtATime.get(i)));
			assertVerified(exchanges);
		}
	}

	@Test
	public void testInternalAuthenticateFirstTheMessage() throws Exception {
		EmulatedMts7Card card = fidesmo().build();
		Messages messages = new Messages(card);

		internalAuthenticateFirst().createCard(messages, select(card));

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
	public void testInternalAuthenticateFirstGetResponseIsSentIfTheCommandBeforeItSaidThatThereIsMore() throws Exception {
		EmulatedMts7Card card = samtrafiken().build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3), 3, true).createCard(messages, select(card));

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
	public void testInternalAuthenticateFirstGetResponseIsNotSentToACardWhichReturnedAllOfItsMtb() throws Exception {
		// as testStatusOfGetResponseWhichIsNotKnownTakesAnotherMessage, where the GET RESPONSE has to be sent to such a card for INTERNAL AUTHENTICATE to be
		EmulatedMts7Card card = norwayPrototype1().build();
		Mts7Exchange failing = command -> {
			if ((command[1] & 0xFF) == 0xC0) {
				throw new AssertionError("The card is not to be sent GET RESPONSE");
			}
			return card.transceive(command);
		};
		Messages messages = new Messages(Mts7BulkExchange.over(failing));

		Mts7ApduExchanges exchanges = internalAuthenticateFirst().createCard(messages, select(card));

		assertEquals(1, messages.messages.size());
		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testInternalAuthenticateFirstGoesAfterSelectApplicationAndTheApplicationRelatedData() throws Exception {
		EmulatedMts7Card notSelected = norwayPrototype1().build();
		Messages forSelect = new Messages(notSelected);
		Mts7ApduExchanges exchanges = internalAuthenticateFirst().createCard(forSelect, null);

		assertEquals(1, forSelect.messages.size());
		assertThat(forSelect.names(0)).containsExactly("SELECT", "INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE");
		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);

		// the select application response has no application-related data
		EmulatedMts7Card card = norwayPrototype1().withSelectApplication(select -> select.empty()).build();
		Messages forApplicationRelatedData = new Messages(card);
		exchanges = internalAuthenticateFirst().createCard(forApplicationRelatedData, select(card));

		assertEquals(1, forApplicationRelatedData.messages.size());
		assertThat(forApplicationRelatedData.names(0)).containsExactly("GET DATA 6E", "INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE");
		assertThat(names(exchanges)).containsExactly("SELECT", "GET DATA 6E", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testInternalAuthenticateFirstMtbInMoreResponsesThanThereAreGetResponsesTakesOneMoreMessageWithGetResponsesOnly() throws Exception {
		// 100 bytes of the MTB, 100 and 42: the card has been asked to sign, so what is left to ask for is the GET RESPONSE, and nothing but GET RESPONSE is sent
		EmulatedMts7Card card = norwayPrototype1().withGetMobileTicketBundle(bundle -> bundle.inParts(100)).build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = internalAuthenticateFirst().createCard(messages, select(card));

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
	public void testInternalAuthenticateFirstMoreGetResponsesInTheMessageForAMtbInMoreResponses() throws Exception {
		EmulatedMts7Card card = norwayPrototype1().withGetMobileTicketBundle(bundle -> bundle.inParts(100)).build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3), 2, true).createCard(messages, select(card));

		assertEquals(1, messages.messages.size());
		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA", "GET RESPONSE", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testInternalAuthenticateFirstWithoutGetResponsesInTheMessageAMtbInTwoResponsesTakesAnotherMessage() throws Exception {
		EmulatedMts7Card card = samtrafiken().build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3), 0, true).createCard(messages, select(card));

		assertEquals(2, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("INTERNAL AUTHENTICATE", "GET NEXT DATA");
		assertThat(messages.names(1)).containsExactly("GET RESPONSE");
		assertVerified(exchanges);
	}

	@Test
	public void testInternalAuthenticateFirstCardWhichAsksForTheExactLeIsReadInTwoMessagesWithoutInternalAuthenticateInTheSecond() throws Exception {
		EmulatedMts7Card pristine = norwayPrototype1().build();
		EmulatedMts7Card card = pristine.copy();
		EmulatedMts7Card forOneAtATime = pristine.copy();
		Messages messages = new Messages(Mts7BulkExchange.over(askingForTheExactLe(card)));

		Mts7ApduExchanges exchanges = internalAuthenticateFirst().createCard(messages, select(card));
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
	public void testInternalAuthenticateFirstCardWhichRejectsExtendedLengthTakesTwoMessages() throws Exception {
		// as testCardWhichRejectsExtendedLengthAfterSayingThatItSupportsIt, which takes three: INTERNAL AUTHENTICATE has been sent
		EmulatedMts7Card pristine = EmulatedMts7Card.newBuilder(issuer71).withExtendedLength(false).withExtendedLengthInformation(1000, 1000).build();
		EmulatedMts7Card card = pristine.copy();
		EmulatedMts7Card forOneAtATime = pristine.copy();
		Messages messages = new Messages(Mts7BulkExchange.withExtendedLength(Mts7BulkExchange.over(card), true));

		Mts7ApduExchanges exchanges = internalAuthenticateFirst().createCard(messages, select(card));
		Mts7ApduExchanges oneAtATime = new Mts7ApduExchangesFactory(new Random(3)).createCard(Mts7Exchange.withExtendedLength(forOneAtATime, true), null);

		assertEquals(2, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("INTERNAL AUTHENTICATE", "GET NEXT DATA (extended)", "GET RESPONSE (extended)");
		assertThat(messages.names(1)).containsExactly("GET NEXT DATA", "GET RESPONSE (extended)");
		assertThat(names(exchanges)).containsExactlyElementsOf(names(oneAtATime));
		assertVerified(exchanges);
	}

	@Test
	public void testInternalAuthenticateFirstTransportWhichDoesNotStopDoesNoHarmForAnMtbInMoreResponses() throws Exception {
		// the card is sent all of the messages, but nothing in them cuts off what the card has left to return, so there is nothing to read again
		EmulatedMts7Card card = norwayPrototype1().withGetMobileTicketBundle(bundle -> bundle.inParts(100)).build();
		Messages messages = new Messages((Mts7BulkExchange) instructions -> {
			List<byte[]> responses = new ArrayList<>();
			for (Mts7BulkInstruction instruction : instructions) {
				responses.add(card.transceive(instruction.getCommand()));
			}
			return responses;
		});

		Mts7ApduExchanges exchanges = internalAuthenticateFirst().createCard(messages, select(card));

		assertEquals(2, messages.messages.size());
		// and the GET RESPONSE which was added to the second message, which the card is sent as the transport does not stop, and answers with an error
		assertThat(names(card.getCommands())).containsExactly("SELECT", "INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE", "GET RESPONSE", "GET RESPONSE");
		assertThat(names(exchanges)).containsExactly("SELECT", "GET NEXT DATA", "GET RESPONSE", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testInternalAuthenticateFirstTransportWhichDoesNotStopAfterACommandWhichTheFactoryAsksAgainReadsTheCardAgain() throws Exception {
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

		Mts7ApduExchanges exchanges = internalAuthenticateFirst().createCard(messages, select(card));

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
	public void testInternalAuthenticateFirstCardWhichDoesNotReturnItsMtbAfterSigningIsReadTheOtherWay() throws Exception {
		EmulatedMts7Card pristine = norwayPrototype1().build();
		EmulatedMts7Card card = pristine.copy();
		EmulatedMts7Card forOneAtATime = pristine.copy();
		Mts7Exchange refusing = notReturningTheMtbAfterSigning(card);
		Messages messages = new Messages(Mts7BulkExchange.over(refusing));

		byte[] select = refusing.transceive(SELECT);
		Mts7ApduExchanges exchanges = internalAuthenticateFirst().createCard(messages, select);
		Mts7ApduExchanges oneAtATime = new Mts7ApduExchangesFactory(new Random(3)).createCard(forOneAtATime, null);

		// the message stops at the GET NEXT DATA which was rejected, and the card is read from SELECT, one command to a message, with INTERNAL AUTHENTICATE last
		assertEquals(1 + 3, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE");
		assertThat(names(card.getCommands())).containsExactly("SELECT", "INTERNAL AUTHENTICATE", "SELECT", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertThat(names(exchanges)).containsExactlyElementsOf(names(oneAtATime));
		assertVerified(exchanges);
	}

	@Test
	public void testInternalAuthenticateFirstCardWhichNeverReturnsItsMtbIsBlamedAsWhenReadOneCommandAtATime() throws Exception {
		EmulatedMts7Card pristine = norwayPrototype1().build();
		EmulatedMts7Card card = pristine.copy();
		EmulatedMts7Card forOneAtATime = pristine.copy();
		Mts7Exchange noMtb = command -> (command[1] & 0xFF) == 0xCC ? new byte[] { 0x6A, (byte) 0x88 } : card.transceive(command);
		Mts7Exchange noMtbOneAtATime = command -> (command[1] & 0xFF) == 0xCC ? new byte[] { 0x6A, (byte) 0x88 } : forOneAtATime.transceive(command);

		UnexpectedCardResponseException bulk = assertThrows(UnexpectedCardResponseException.class,
				() -> internalAuthenticateFirst().createCard(Mts7BulkExchange.over(noMtb), noMtb.transceive(SELECT)));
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
	public void testInternalAuthenticateFirstFailureBeforeInternalAuthenticateIsNotReadAgain() throws Exception {
		// SELECT is not answered with success: the message stops, and INTERNAL AUTHENTICATE was not sent, so there is nothing to be read the other way
		EmulatedMts7Card card = norwayPrototype1().build();
		Messages messages = new Messages(Mts7BulkExchange.over(command -> new byte[] { 0x6A, (byte) 0x82 }));

		assertThrows(UnableToSelectApplicationException.class, () -> internalAuthenticateFirst().createCard(messages, null));

		assertEquals(1, messages.messages.size());
		assertEquals(0, card.getCommands().size());
	}

	@Test
	public void testInternalAuthenticateFirstSelectApplicationResponseInPartsIsReadOneCommandAtATime() throws Exception {
		EmulatedMts7Card card = norwayPrototype1().withSelectApplication(select -> select.inParts(16)).build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = internalAuthenticateFirst().createCard(messages, select(card));

		assertThat(names(exchanges)).containsExactly("SELECT", "GET RESPONSE", "GET RESPONSE", "GET NEXT DATA", "INTERNAL AUTHENTICATE");
		assertEquals(4, messages.messages.size());
		assertVerified(exchanges);
	}

	@Test
	public void testInternalAuthenticateFirstMtbInMoreResponsesThanPlannedHasGetResponsesInTheContinuation() throws Exception {
		// 60 bytes of the MTB in each of four responses, and 2 in the fifth: the message has the first GET RESPONSE, and each message after it has one which was
		// not planned, and one more in case the card says that there is more
		EmulatedMts7Card pristine = norwayPrototype1().withGetMobileTicketBundle(bundle -> bundle.inParts(60)).build();
		EmulatedMts7Card card = pristine.copy();
		EmulatedMts7Card cardForDefault = pristine.copy();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = internalAuthenticateFirst().createCard(messages, select(card));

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
	public void testInternalAuthenticateFirstManyResponsesAreOneMessageForEachGetResponsesInTheMessage() throws Exception {
		// nine responses: the first message has the first four GET RESPONSE commands, and the second has the fifth and the four which come after it (the last of
		// which is not sent, as the card says that it has returned everything)
		EmulatedMts7Card pristine = norwayPrototype1().withGetMobileTicketBundle(bundle -> bundle.inParts(30)).build();
		EmulatedMts7Card card = pristine.copy();
		EmulatedMts7Card cardForDefault = pristine.copy();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3), 4, true).createCard(messages, select(card));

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
	public void testInternalAuthenticateFirstNoGetResponsesAreAddedToOneWhichAskedForAnotherLe() throws Exception {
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

		Mts7ApduExchanges exchanges = internalAuthenticateFirst().createCard(messages, select(card));

		assertEquals(3, messages.messages.size());
		assertThat(messages.names(0)).containsExactly("INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE");
		// with the Le which the card asked for, and nothing after it
		assertThat(messages.names(1)).containsExactly("GET RESPONSE");
		assertThat(messages.messages.get(1).get(0).getCommand()).isEqualTo(hexStringToByteArray("00C0000064"));
		assertThat(messages.names(2)).containsExactly("GET RESPONSE", "GET RESPONSE");
		assertVerified(exchanges);
	}

	// a card which supports an extended Le for GET NEXT DATA, and rejects one for GET RESPONSE (MTS7 section 3.1.4)
	private static Mts7Exchange rejectingAnExtendedGetResponse(EmulatedMts7Card card) {
		return command -> (command[1] & 0xFF) == 0xC0 && command.length == 7 ? new byte[] { 0x67, 0x00 } : card.transceive(command);
	}

	@Test
	public void testInternalAuthenticateFirstCardWhichRejectsAnExtendedGetResponseIsAskedForTheShortOnesWhichTheFactoryGoesOnWith() throws Exception {
		// The factory sends the GET RESPONSE of the message, which the card rejects, and then goes on with a short Le for the parts: so does the GET RESPONSE which
		// is added to the message for the parts which were not planned
		EmulatedMts7Card pristine = EmulatedMts7Card.newBuilder(issuer71).withGetMobileTicketBundle(bundle -> bundle.inParts(60)).build();
		EmulatedMts7Card card = pristine.copy();
		EmulatedMts7Card forOneAtATime = pristine.copy();
		Messages messages = new Messages(Mts7BulkExchange.withExtendedLength(Mts7BulkExchange.over(rejectingAnExtendedGetResponse(card)), true));

		Mts7ApduExchanges exchanges = internalAuthenticateFirst().createCard(messages, select(card));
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
	public void testInternalAuthenticateFirstCardWhichRejectsAnExtendedGetResponseDoesNotGetTheOtherPlannedOnesAgain() throws Exception {
		// four GET RESPONSE commands are planned, with an extended Le, and the card rejects the first: the three which are left are for an Le which the factory
		// has left, so they are not sent. The second message has the short one which the factory asks for, and four more, of which the card is sent three, as
		// the message stops when it says that it has returned everything
		EmulatedMts7Card pristine = EmulatedMts7Card.newBuilder(issuer71).withGetMobileTicketBundle(bundle -> bundle.inParts(60)).build();
		EmulatedMts7Card card = pristine.copy();
		EmulatedMts7Card forOneAtATime = pristine.copy();
		Messages messages = new Messages(Mts7BulkExchange.withExtendedLength(Mts7BulkExchange.over(rejectingAnExtendedGetResponse(card)), true));

		Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3), 4, true).createCard(messages, select(card));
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
	public void testCardWhichRejectsAnExtendedLeForGetNextDataAndGetResponseIsReadAgain() throws Exception {
		// Not solved, and so what is tested is that the read is right, not that it is quick: the card says that it returns long responses, and rejects an
		// extended Le for both commands. The message has GET NEXT DATA with a short Le after the rejection, and the GET RESPONSE which was planned, with an
		// extended Le, which is rejected. The factory then asks for a short one after a command which was sent, so the card is read again from SELECT.
		for (boolean first : new boolean[] { true, false }) {
			EmulatedMts7Card pristine = EmulatedMts7Card.newBuilder(issuer71).withExtendedLength(false).withExtendedLengthInformation(1000, 1000)
					.withGetMobileTicketBundle(bundle -> bundle.inParts(60)).build();
			EmulatedMts7Card card = pristine.copy();
			EmulatedMts7Card forOneAtATime = pristine.copy();
			Messages messages = new Messages(Mts7BulkExchange.withExtendedLength(Mts7BulkExchange.over(card), true));

			Mts7ApduExchanges exchanges = new Mts7BulkApduExchangesFactory(new Random(3), 1, first).createCard(messages, select(card));
			Mts7ApduExchanges oneAtATime = new Mts7ApduExchangesFactory(new Random(3)).createCard(Mts7Exchange.withExtendedLength(forOneAtATime, true), null);

			assertThat(names(exchanges)).containsExactlyElementsOf(names(oneAtATime));
			// the SELECT of the test, and the one which reads it again
			assertEquals(2, names(card.getCommands()).stream().filter("SELECT"::equals).count());
			assertVerified(exchanges);
		}
	}

	@Test
	public void testNegativeNumberOfGetResponses() {
		assertThrows(IllegalArgumentException.class, () -> new Mts7BulkApduExchangesFactory(new Random(), -1));
		assertThrows(IllegalArgumentException.class, () -> new Mts7BulkApduExchangesFactory(new Random(), -1, true));
	}
}
