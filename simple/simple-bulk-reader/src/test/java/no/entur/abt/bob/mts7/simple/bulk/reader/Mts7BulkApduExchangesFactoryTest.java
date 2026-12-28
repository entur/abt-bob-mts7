package no.entur.abt.bob.mts7.simple.bulk.reader;

import static no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter.hexStringToByteArray;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Random;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.exception.MalformedCardResponseException;
import no.entur.abt.bob.mts7.api.exception.UnableToSelectApplicationException;
import no.entur.abt.bob.mts7.api.exception.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory;
import no.entur.abt.bob.mts7.core.VerifyKeyPairMts7CardFactory;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchange;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;
import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;

public class Mts7BulkApduExchangesFactoryTest {

	private static final byte[] SELECT = hexStringToByteArray("00A4040006A0000007810100");

	private static final String[] MESSAGE = { "INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE" };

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

	/** Sends the card the commands, and records the messages. By default, it stops if a status is not the expected one. */

	private static final class Messages implements Mts7BulkExchange {

		private final Mts7Exchange card;
		private final boolean stops;
		private final List<List<Mts7BulkCommand>> messages = new ArrayList<>();

		private Messages(Mts7Exchange card) {
			this(card, true);
		}

		private Messages(Mts7Exchange card, boolean stops) {
			this.card = card;
			this.stops = stops;
		}

		@Override
		public List<byte[]> transceive(List<Mts7BulkCommand> commands) throws IOException {
			messages.add(new ArrayList<>(commands));
			List<byte[]> responses = new ArrayList<>();
			for (Mts7BulkCommand command : commands) {
				byte[] response = card.transceive(command.getCommand());
				responses.add(response);
				if (stops && !command.isExpected(response)) {
					break;
				}
			}
			return responses;
		}

		private List<String> names(int message) {
			List<byte[]> commands = new ArrayList<>();
			for (Mts7BulkCommand command : messages.get(message)) {
				commands.add(command.getCommand());
			}
			return Mts7BulkApduExchangesFactoryTest.names(commands);
		}
	}

	private static String name(byte[] command) {
		switch (command[1] & 0xFF) {
		case 0xA4:
			return "SELECT";
		case 0xCA:
			return "GET DATA";
		case 0xCC:
			return "GET NEXT DATA";
		case 0xC0:
			return "GET RESPONSE";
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

	private static Mts7ApduExchanges read(Mts7BulkExchange exchange, byte[] selectApplicationResponse) throws Exception {
		return new Mts7BulkApduExchangesFactory(new Random(3)).createCardInBulk(exchange, selectApplicationResponse);
	}

	private static Mts7ApduExchanges readOneCommandAtATime(Mts7Exchange card) throws Exception {
		return new Mts7ApduExchangesFactory(new Random(3)).createCard(card, null);
	}

	private static void assertVerified(Mts7ApduExchanges exchanges) throws Exception {
		assertTrue(new VerifyKeyPairMts7CardFactory().create(exchanges).isVerifiedPrivateKeyPresent());
	}

	// the card, but with another response to one of the commands
	private static Mts7Exchange responding(Mts7Exchange card, int ins, byte[] response) {
		return command -> (command[1] & 0xFF) == ins ? response : card.transceive(command);
	}

	private static void assertReadInMessages(EmulatedMts7Card pristine, int expectedMessages) throws Exception {
		assertReadInMessages(pristine, expectedMessages, true);
		assertReadInMessages(pristine, expectedMessages, false);
	}

	private static void assertReadInMessages(EmulatedMts7Card pristine, int expectedMessages, boolean stops) throws Exception {
		EmulatedMts7Card card = pristine.copy();
		Messages messages = new Messages(card, stops);

		Mts7ApduExchanges exchanges = read(messages, card.transceive(SELECT));

		assertEquals(expectedMessages, messages.messages.size());
		assertThat(messages.names(0)).containsExactly(MESSAGE);
		for (int i = 1; i < expectedMessages; i++) {
			assertThat(messages.names(i)).containsExactly("GET RESPONSE");
		}
		assertThat(names(card.getCommands())).containsOnlyOnce("SELECT", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);

		// the same exchanges as when it is read one command at a time, but with INTERNAL AUTHENTICATE after SELECT, and for the signature, which is not the
		// same each time, and the signature counter in the response to SELECT
		List<Mts7ApduExchange> expected = new ArrayList<>(readOneCommandAtATime(pristine.copy()).getExchanges());
		expected.add(1, expected.remove(expected.size() - 1));
		List<Mts7ApduExchange> actual = exchanges.getExchanges();
		assertEquals(expected.size(), actual.size());
		for (int i = 0; i < expected.size(); i++) {
			assertArrayEquals(expected.get(i).getCommand(), actual.get(i).getCommand(), "command " + i);
			if (i > 1) {
				assertArrayEquals(expected.get(i).getResponse(), actual.get(i).getResponse(), "response " + i);
			}
		}
	}

	@Test
	public void testCardsSeenSoFarAreReadInOneMessage() throws Exception {
		assertReadInMessages(norwayPrototype1().build(), 1);
		assertReadInMessages(fidesmo().build(), 1);
		assertReadInMessages(samtrafiken().build(), 1);
	}

	@Test
	public void testMoreOfTheMtbTakesAMessageForEachGetResponse() throws Exception {
		// 100 bytes of the MTB, 100 and 42
		assertReadInMessages(norwayPrototype1().withGetMobileTicketBundle(bundle -> bundle.inParts(100)).build(), 2);
		// 50 four times, and 42
		assertReadInMessages(norwayPrototype1().withGetMobileTicketBundle(bundle -> bundle.inParts(50)).build(), 4);
	}

	@Test
	public void testBiggerMtbs() throws Exception {
		// an RSA key or signature is 256 bytes, where one for EC is 64
		EmulatedMts7CardIssuer rsaIssuer = EmulatedMts7CardIssuer.rsa(10, "10:1");
		KeyPair rsaKeyPair = EmulatedMts7CardIssuer.generateRsaKeyPair();

		// up to 512 bytes
		assertReadInMessages(EmulatedMts7Card.newBuilder(issuer10).withKeyPair(rsaKeyPair).asSamtrafikenCard().build(), 1);
		assertReadInMessages(EmulatedMts7Card.newBuilder(rsaIssuer).asSamtrafikenCard().build(), 1);
		// up to 768 bytes
		assertReadInMessages(EmulatedMts7Card.newBuilder(rsaIssuer).withKeyPair(rsaKeyPair).asSamtrafikenCard().build(), 2);
	}

	@Test
	public void testWithoutASelectApplicationResponseTheCardIsReadOneCommandToAMessage() throws Exception {
		EmulatedMts7Card card = samtrafiken().build();
		Messages messages = new Messages(card);

		Mts7ApduExchanges exchanges = read(messages, null);

		assertEquals(4, messages.messages.size());
		assertThat(names(card.getCommands())).containsExactly("SELECT", "GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");
		assertThat(names(exchanges)).containsExactlyElementsOf(names(card.getCommands()));
		assertVerified(exchanges);
	}

	@Test
	public void testSelectApplicationResponseWithoutApplicationRelatedDataGoesOnOneCommandToAMessage() throws Exception {
		EmulatedMts7Card empty = norwayPrototype1().withSelectApplication(select -> select.empty()).build();
		Messages messages = new Messages(empty);
		assertVerified(read(messages, empty.transceive(SELECT)));
		assertEquals(3, messages.messages.size());
		assertThat(names(empty.getCommands())).containsExactly("SELECT", "GET DATA", "GET NEXT DATA", "INTERNAL AUTHENTICATE");

		// there is more of the response
		EmulatedMts7Card inParts = norwayPrototype1().withSelectApplication(select -> select.inParts(40)).build();
		Mts7ApduExchanges exchanges = read(new Messages(inParts), inParts.transceive(SELECT));
		assertThat(names(inParts.getCommands())).startsWith("SELECT", "GET RESPONSE").containsOnlyOnce("SELECT", "INTERNAL AUTHENTICATE");
		assertVerified(exchanges);
	}

	@Test
	public void testSelectApplicationWhichFailedIsNotFollowedByCommands() {
		Messages messages = new Messages(command -> {
			throw new IOException("Not expected");
		});
		assertThrows(UnableToSelectApplicationException.class, () -> read(messages, new byte[] { 0x6A, (byte) 0x82 }));
		assertEquals(0, messages.messages.size());
	}

	@Test
	public void testCardIsNotSentMoreCommandsIfItDoesNotSign() throws Exception {
		EmulatedMts7Card pristine = samtrafiken().withInternalAuthenticate(authenticate -> authenticate.statusWord(0x6985)).build();

		EmulatedMts7Card card = pristine.copy();
		Messages messages = new Messages(card);
		assertThrows(UnexpectedCardResponseException.class, () -> read(messages, card.transceive(SELECT)));
		assertEquals(0x9000, messages.messages.get(0).get(0).getExpectedStatus());
		assertFalse(messages.messages.get(0).get(1).hasExpectedStatus());
		assertFalse(messages.messages.get(0).get(2).hasExpectedStatus());
		// the card reader stops, and the card is read again
		assertThat(names(card.getCommands())).containsExactly("SELECT", "INTERNAL AUTHENTICATE", "SELECT", "GET NEXT DATA", "GET RESPONSE",
				"INTERNAL AUTHENTICATE");

		// the same exception with a card reader which cannot stop
		EmulatedMts7Card notStopped = pristine.copy();
		assertThrows(UnexpectedCardResponseException.class, () -> read(new Messages(notStopped, false), notStopped.transceive(SELECT)));
		assertThat(names(notStopped.getCommands())).startsWith("SELECT", "INTERNAL AUTHENTICATE", "GET NEXT DATA", "GET RESPONSE", "SELECT");
	}

	@Test
	public void testSignatureInPartsReadsTheCardAgain() throws Exception {
		for (boolean stops : new boolean[] { true, false }) {
			EmulatedMts7Card card = norwayPrototype1().withInternalAuthenticate(authenticate -> authenticate.inParts(40)).build();
			Messages messages = new Messages(card, stops);

			Mts7ApduExchanges exchanges = read(messages, card.transceive(SELECT));

			// SELECT, GET NEXT DATA, INTERNAL AUTHENTICATE and GET RESPONSE
			assertEquals(1 + 4, messages.messages.size());
			assertVerified(exchanges);
			// with the same challenge, as it is the same read, and the challenge may be from a server
			assertThat(messages.messages.get(3).get(0).getCommand()).isEqualTo(messages.messages.get(0).get(0).getCommand());
		}
	}

	@Test
	public void testCardWhichDoesNotReturnItsMtbAfterSigningIsReadAgain() throws Exception {
		EmulatedMts7Card card = norwayPrototype1().build();
		boolean[] signed = new boolean[1];
		Messages messages = new Messages(command -> {
			if ((command[1] & 0xFF) == 0xA4) {
				signed[0] = false;
			} else if ((command[1] & 0xFF) == 0x88) {
				signed[0] = true;
			} else if (signed[0]) {
				return new byte[] { 0x6A, (byte) 0x88 };
			}
			return card.transceive(command);
		});

		assertVerified(read(messages, card.transceive(SELECT)));

		assertEquals(1 + 3, messages.messages.size());
	}

	@Test
	public void testOtherStatusOnceReadsTheCardAgain() throws Exception {
		for (boolean stops : new boolean[] { true, false }) {
			// to each of the commands, also in a message of its own; 6CF2 asks for another Le
			for (int ins : new int[] { 0x88, 0xCC, 0xC0 }) {
				for (byte[] response : new byte[][] { { 0x6C, (byte) 0xF2 }, { 0x67, 0x00 }, { 0x6F, 0x00 }, { (byte) 0x90 }, null }) {
					for (int failing = 1; failing <= (ins == 0xC0 ? 2 : 1); failing++) {
						EmulatedMts7Card card = norwayPrototype1().withGetMobileTicketBundle(bundle -> bundle.inParts(100)).build();
						int[] left = new int[] { failing };
						Messages messages = new Messages(command -> (command[1] & 0xFF) == ins && --left[0] == 0 ? response : card.transceive(command), stops);

						assertVerified(read(messages, card.transceive(SELECT)));

						assertThat(names(card.getCommands()).stream().filter("SELECT"::equals)).hasSize(2);
					}
				}
			}
		}
	}

	@Test
	public void testCardIsBlamedAsWhenReadOneCommandAtATime() throws Exception {
		for (boolean stops : new boolean[] { true, false }) {
			for (int ins : new int[] { 0x88, 0xCC, 0xC0 }) {
				for (byte[] response : new byte[][] { { 0x6A, (byte) 0x88 }, { 0x67, 0x00 }, { (byte) 0x90 }, {} }) {
					EmulatedMts7Card pristine = samtrafiken().build();
					EmulatedMts7Card card = pristine.copy();

					UnexpectedCardResponseException bulk = assertThrows(UnexpectedCardResponseException.class,
							() -> read(new Messages(responding(card, ins, response), stops), card.transceive(SELECT)));
					UnexpectedCardResponseException oneAtATime = assertThrows(UnexpectedCardResponseException.class,
							() -> readOneCommandAtATime(responding(pristine.copy(), ins, response)));

					assertEquals(ins, bulk.getCommand()[1] & 0xFF);
					assertEquals(oneAtATime.getCommand().length, bulk.getCommand().length);
					assertArrayEquals(oneAtATime.getResponse(), bulk.getResponse());
				}
			}
		}
	}

	@Test
	public void testCardWhichKeepsSayingThatThereIsMoreIsBlamed() throws Exception {
		EmulatedMts7Card card = norwayPrototype1().withGetMobileTicketBundle(bundle -> bundle.endless()).build();
		Messages messages = new Messages(card);

		assertThrows(UnexpectedCardResponseException.class, () -> read(messages, card.transceive(SELECT)));

		// 256 GET RESPONSE commands, of which one is in the first message, and then SELECT, GET NEXT DATA and 256 more
		assertEquals(256 + 2 + 256, messages.messages.size());
	}

	@Test
	public void testMissingResponse() throws Exception {
		// not needed
		EmulatedMts7Card card = norwayPrototype1().build();
		Messages messages = new Messages(card);
		assertVerified(read(commands -> messages.transceive(commands).subList(0, 2), card.transceive(SELECT)));
		assertEquals(1, messages.messages.size());

		// needed, and there when the card is read again
		EmulatedMts7Card longer = samtrafiken().build();
		Messages all = new Messages(longer);
		assertVerified(read(commands -> {
			List<byte[]> responses = all.transceive(commands);
			return commands.size() > 1 ? responses.subList(0, 2) : responses;
		}, longer.transceive(SELECT)));
		assertEquals(1 + 4, all.messages.size());

		// never there, which is blamed on the reader
		byte[] select = norwayPrototype1().build().transceive(SELECT);
		assertThrows(MalformedCardResponseException.class, () -> read(commands -> Collections.emptyList(), select));
	}

	@Test
	public void testTransportErrors() throws Exception {
		byte[] select = norwayPrototype1().build().transceive(SELECT);

		assertThat(assertThrows(IOException.class, () -> read(commands -> null, select)))
				.hasMessageContaining("at most 3 responses")
				.hasMessageContaining("got none");
		assertThat(assertThrows(IOException.class, () -> read(commands -> Collections.nCopies(4, new byte[] { (byte) 0x90, 0x00 }), select)))
				.hasMessageContaining("at most 3 responses")
				.hasMessageContaining("got 4");

		// not read again
		int[] messages = new int[1];
		IOException e = assertThrows(IOException.class, () -> read(commands -> {
			messages[0]++;
			throw new IOException("The card is gone");
		}, select));
		assertEquals("The card is gone", e.getMessage());
		assertEquals(1, messages[0]);
	}

	@Test
	public void testTransportCanBeALambda() throws Exception {
		// which the compiler can tell from an Mts7Exchange
		EmulatedMts7Card card = norwayPrototype1().build();
		Messages messages = new Messages(card);

		assertVerified(new Mts7BulkApduExchangesFactory().createCardInBulk(commands -> messages.transceive(commands), card.transceive(SELECT)));
	}

	@Test
	public void testChallengeFromAServer() throws Exception {
		byte[] challenge = new byte[32];
		Arrays.fill(challenge, (byte) 7);
		Mts7BulkApduExchangesFactory factory = new Mts7BulkApduExchangesFactory();

		// in one message, and with one command to a message, as there is no select application response
		EmulatedMts7Card card = norwayPrototype1().build();
		Mts7ApduExchanges bulk = factory.createCardInBulk(new Messages(card), card.transceive(SELECT), challenge);
		Mts7ApduExchanges simple = factory.createCardInBulk(new Messages(norwayPrototype1().build()), null, challenge);

		for (Mts7ApduExchanges exchanges : Arrays.asList(bulk, simple)) {
			assertVerified(exchanges);
			assertArrayEquals(challenge, new Mts7ApduPayloadsFactory().createCard(exchanges).getInternalAuthenticateInput());
		}
	}

	@Test
	public void testManyReadsWithOneInstance() throws Exception {
		Mts7BulkApduExchangesFactory factory = new Mts7BulkApduExchangesFactory();
		List<byte[]> challenges = new ArrayList<>();
		for (EmulatedMts7Card card : Arrays.asList(norwayPrototype1().build(), samtrafiken().build(), fidesmo().build())) {
			Messages messages = new Messages(card);
			assertVerified(factory.createCardInBulk(messages, card.transceive(SELECT)));
			challenges.add(messages.messages.get(0).get(0).getCommand());
		}
		assertThat(challenges).doesNotHaveDuplicates();
	}
}
