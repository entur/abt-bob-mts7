package no.entur.abt.bob.mts7.simple.bulk.reader;

import static no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter.hexStringToByteArray;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Random;
import java.util.function.Supplier;

import org.junit.jupiter.api.BeforeAll;

import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.api.apdu.CommandAPDU;
import no.entur.abt.bob.mts7.core.VerifyKeyPairMts7CardFactory;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;
import no.entur.abt.bob.mts7.emulator.StatusWords;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchange;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;
import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;

/**
 * The cards which are known, and what is needed to read them in as few messages as possible and compare the exchanges with those which reading them one
 * command at a time gets, for the tests of the bulk factories. The cards are emulated, and answer as the real ones did, but for a GET RESPONSE which they have
 * nothing left for (see {@linkplain #answeringNothingLeftWith(byte[], EmulatedMts7Card)}). See <code>docs/BULK_READ.md</code>.
 */

abstract class BulkTestSupport {

	static final byte[] SELECT = hexStringToByteArray("00A4040006A0000007810100");

	static EmulatedMts7CardIssuer issuer10;

	static EmulatedMts7CardIssuer issuer36;

	static EmulatedMts7CardIssuer issuer71;

	@BeforeAll
	public static void createIssuers() throws Exception {
		issuer10 = EmulatedMts7CardIssuer.ec(10, "10:1");
		issuer36 = EmulatedMts7CardIssuer.ec(36, "h2");
		issuer71 = EmulatedMts7CardIssuer.ec(71, "mtb-prd-20261125");
	}

	// the cards seen so far, with the MTB which each had

	static EmulatedMts7Card.Builder samtrafiken() {
		// 258 bytes: 256, and 2 more
		return EmulatedMts7Card.newBuilder(issuer10).withKeyId("10:1234567890123456789012345678").withSerial(0x175F96B61DL).withSignatureCounter(0x287)
				.asSamtrafikenCard();
	}

	static EmulatedMts7Card.Builder fidesmo() {
		// 232 bytes
		return EmulatedMts7Card.newBuilder(issuer36).withSerial(0x0114C5C31EBBL).withSignatureCounter(1).asFidesmoCard();
	}

	static EmulatedMts7Card.Builder norwayPrototype1() {
		// 242 bytes
		return EmulatedMts7Card.newBuilder(issuer71).withSerial(0xF165B70E6CB3L).withSignatureCounter(1).asNorwayPrototype1Card();
	}

	/** The messages which were sent, to a card. */

	static final class Messages implements Mts7BulkExchange {

		final Mts7BulkExchange delegate;
		final List<List<Mts7BulkCommand>> messages = new ArrayList<>();

		Messages(Mts7BulkExchange delegate) {
			this.delegate = delegate;
		}

		Messages(Mts7Exchange card) {
			this(Mts7BulkExchange.over(card));
		}

		@Override
		public List<byte[]> transceive(List<Mts7BulkCommand> commands) throws IOException {
			messages.add(new ArrayList<>(commands));
			return delegate.transceive(commands);
		}

		@Override
		public boolean isExtendedLengthSupported() {
			return delegate.isExtendedLengthSupported();
		}

		List<String> names(int message) {
			List<String> names = new ArrayList<>();
			for (Mts7BulkCommand command : messages.get(message)) {
				names.add(name(command.getCommand()));
			}
			return names;
		}

		// the expected status of each command, or null for one without
		List<Integer> expected(int message) {
			List<Integer> expected = new ArrayList<>();
			for (Mts7BulkCommand command : messages.get(message)) {
				expected.add(command.hasExpectedStatus() ? command.getExpectedStatus() : null);
			}
			return expected;
		}
	}

	/** What a card reader does if the card responds with another status than the expected one. */

	enum CardReader {

		/** Does not send the commands after it, and returns the response. */
		STOPS(true, true),
		/** Does not send the commands after it, and does not return the response. */
		STOPS_AND_LEAVES_OUT_THE_RESPONSE(true, false),
		/** Cannot check a status, so all of the commands are sent, and all of the responses are returned. */
		SENDS_ALL(false, true),
		/** Sends the commands after it, but does not return the response. */
		SENDS_ALL_AND_LEAVES_OUT_THE_RESPONSE(false, false);

		private final boolean stops;
		private final boolean returnsTheResponse;

		CardReader(boolean stops, boolean returnsTheResponse) {
			this.stops = stops;
			this.returnsTheResponse = returnsTheResponse;
		}

		Mts7BulkExchange over(Mts7Exchange card) {
			if (this == STOPS) {
				return Mts7BulkExchange.over(card);
			}
			return Mts7BulkExchange.withExtendedLength(commands -> {
				List<byte[]> responses = new ArrayList<>();
				for (Mts7BulkCommand command : commands) {
					byte[] response = card.transceive(command.getCommand());
					boolean expected = command.isExpected(response);
					responses.add(expected || returnsTheResponse ? response : null);
					if (!expected && stops) {
						break;
					}
				}
				return responses;
			}, card.isExtendedLengthSupported());
		}
	}

	static String name(byte[] command) {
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

	static List<String> names(List<byte[]> commands) {
		List<String> names = new ArrayList<>();
		for (byte[] command : commands) {
			names.add(name(command));
		}
		return names;
	}

	static List<String> names(Mts7ApduExchanges exchanges) {
		List<String> names = new ArrayList<>();
		for (Mts7ApduExchange exchange : exchanges.getExchanges()) {
			names.add(name(exchange.getCommand()));
		}
		return names;
	}

	static byte[] select(EmulatedMts7Card card) throws IOException {
		// as the platform has done
		return card.transceive(SELECT);
	}

	static Mts7ApduExchanges read(EmulatedMts7Card card, Messages messages) throws Exception {
		return new Mts7BulkApduExchangesFactory(new Random(3)).createCard(messages, select(card));
	}

	static int count(String name, List<String> names) {
		return Collections.frequency(names, name);
	}

	static void assertVerified(Mts7ApduExchanges exchanges) throws Exception {
		Mts7Card verified = new VerifyKeyPairMts7CardFactory().create(exchanges);
		assertTrue(verified.isVerifiedPrivateKeyPresent());
	}

	// what each card is sent, in the order of reading it one command at a time, after SELECT, which has been done
	static final List<String> MTB_IN_ONE_RESPONSE = Arrays.asList("GET NEXT DATA", "INTERNAL AUTHENTICATE");

	static final List<String> MTB_IN_TWO_RESPONSES = Arrays.asList("GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");

	static List<String> withSelect(List<String> commands) {
		List<String> all = new ArrayList<>();
		all.add("SELECT");
		all.addAll(commands);
		return all;
	}

	// a factory for each card, with the same challenge as when it is read one command at a time
	static void assertSameExchangesAsReadingOneCommandAtATime(CardReader cardReader, Supplier<Mts7BulkApduExchangesFactory> factory) throws Exception {
		List<EmulatedMts7Card.Builder> builders = Arrays.asList(samtrafiken(), fidesmo(), norwayPrototype1());

		for (EmulatedMts7Card.Builder builder : builders) {
			EmulatedMts7Card pristine = builder.build();
			EmulatedMts7Card forBulk = pristine.copy();
			EmulatedMts7Card forOneAtATime = pristine.copy();

			Mts7ApduExchanges bulk = factory.get().createCard(cardReader.over(forBulk), select(forBulk));
			Mts7ApduExchanges oneAtATime = new Mts7ApduExchangesFactory(new Random(3)).createCard(forOneAtATime, null);

			assertEquals(oneAtATime.getExchanges().size(), bulk.getExchanges().size());
			for (int i = 0; i < bulk.getExchanges().size(); i++) {
				Mts7ApduExchange expected = oneAtATime.getExchanges().get(i);
				Mts7ApduExchange actual = bulk.getExchanges().get(i);
				if (i == bulk.getExchanges().size() - 1 && count("SELECT", names(forBulk.getCommands())) > 1) {
					// read again, with another challenge
					assertEquals("INTERNAL AUTHENTICATE", name(actual.getCommand()));
				} else {
					assertArrayEquals(expected.getCommand(), actual.getCommand(), "command " + i);
				}
				if (i > 0 && i < bulk.getExchanges().size() - 1) {
					assertArrayEquals(expected.getResponse(), actual.getResponse(), "response " + i);
				} else {
					// the select application response has the signature counter, which the copies of a card share, and the signature is not the same each time
					assertEquals(expected.getResponse().length, actual.getResponse().length);
					assertArrayEquals(Arrays.copyOfRange(expected.getResponse(), expected.getResponse().length - 2, expected.getResponse().length),
							Arrays.copyOfRange(actual.getResponse(), actual.getResponse().length - 2, actual.getResponse().length));
				}
			}
			assertVerified(bulk);
		}
	}

	// what the emulated cards answer to a GET RESPONSE which they have nothing left for
	static boolean isNothingLeft(byte[] command, byte[] response) {
		return (command[1] & 0xFF) == 0xC0 && Arrays.equals(response, StatusWords.NO_PRECISE_DIAGNOSIS);
	}

	/**
	 * A card which answers a GET RESPONSE which it has nothing left for with another status word than the emulated card does, which is always 6F00, as the real
	 * card of Samtrafiken: that of Fidesmo answered 6D00, and the Norway prototype 1 card 6883.
	 */

	static Mts7Exchange answeringNothingLeftWith(byte[] statusWord, EmulatedMts7Card card) {
		return command -> {
			byte[] response = card.transceive(command);
			if (isNothingLeft(command, response)) {
				return statusWord.clone();
			}
			return response;
		};
	}

	/** A card which answers the first GET NEXT DATA with the exact Le which it asks for (6C F2: 242 bytes), as ISO/IEC 7816-4 allows. */

	static Mts7Exchange askingForTheExactLe(EmulatedMts7Card card) {
		boolean[] asked = new boolean[1];
		return command -> {
			if ((command[1] & 0xFF) == 0xCC && !asked[0]) {
				asked[0] = true;
				return new byte[] { 0x6C, (byte) 0xF2 };
			}
			return card.transceive(command);
		};
	}

	// a card which supports an extended Le for GET NEXT DATA, and rejects one for GET RESPONSE (MTS7 section 3.1.4)
	static Mts7Exchange rejectingAnExtendedGetResponse(EmulatedMts7Card card) {
		return command -> (command[1] & 0xFF) == 0xC0 && command.length == 7 ? new byte[] { 0x67, 0x00 } : card.transceive(command);
	}

	// The card says that it returns long responses, and rejects an extended Le for both commands: the factory goes on with a short Le for both.
	static void assertNotReadAgainIfAnExtendedLeIsRejectedForGetNextDataAndGetResponse(Mts7BulkApduExchangesFactory factory, int expectedMessages)
			throws Exception {
		EmulatedMts7Card pristine = EmulatedMts7Card.newBuilder(issuer71).withExtendedLength(false).withExtendedLengthInformation(1000, 1000)
				.withGetMobileTicketBundle(bundle -> bundle.inParts(60)).build();
		EmulatedMts7Card card = pristine.copy();
		EmulatedMts7Card forOneAtATime = pristine.copy();
		Messages messages = new Messages(Mts7BulkExchange.withExtendedLength(Mts7BulkExchange.over(card), true));

		Mts7ApduExchanges exchanges = factory.createCard(messages, select(card));
		Mts7ApduExchanges oneAtATime = new Mts7ApduExchangesFactory(new Random(3)).createCard(Mts7Exchange.withExtendedLength(forOneAtATime, true), null);

		assertThat(names(exchanges)).containsExactlyElementsOf(names(oneAtATime));
		assertEquals(expectedMessages, messages.messages.size());
		// the SELECT of the test only, and one signature
		assertThat(names(card.getCommands())).containsOnlyOnce("SELECT", "INTERNAL AUTHENTICATE").doesNotContain("GET RESPONSE (extended)");
		assertVerified(exchanges);
	}
}
