package no.entur.abt.bob.mts7.simple.bulk.reader;

import static no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter.hexStringToByteArray;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import java.util.function.Supplier;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.api.apdu.CommandAPDU;
import no.entur.abt.bob.mts7.core.VerifyKeyPairMts7CardFactory;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchange;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;
import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;

/**
 * The cards which are known (the emulated ones, which answer as the real ones did), and what is needed to read them in as few messages as possible and compare
 * the exchanges with those which reading them one command at a time gets, for the tests of the bulk factories. See <code>docs/BULK_READ.md</code>.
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

	static EmulatedMts7Card.Builder norwayPrototype1AsFirstIssued() {
		// 259 bytes: 256, and 3 more
		return EmulatedMts7Card.newBuilder(EmulatedMts7CardIssuer.ec(71, "prd-20261104")).withNotBefore("20261215T121555Z").withSerial(0x0AC8BE22EF32L)
				.withSignatureCounter(1).asNorwayPrototype1Card();
	}

	/** The messages which were sent, to a card. */

	static final class Messages implements Mts7BulkExchange {

		final Mts7BulkExchange delegate;
		final List<List<Mts7BulkInstruction>> messages = new ArrayList<>();

		Messages(Mts7BulkExchange delegate) {
			this.delegate = delegate;
		}

		Messages(Mts7Exchange card) {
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

		List<String> names(int message) {
			List<String> names = new ArrayList<>();
			for (Mts7BulkInstruction instruction : messages.get(message)) {
				names.add(name(instruction.getCommand()));
			}
			return names;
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

	static void assertVerified(Mts7ApduExchanges exchanges) throws Exception {
		Mts7Card verified = new VerifyKeyPairMts7CardFactory().create(exchanges);
		assertTrue(verified.isVerifiedPrivateKeyPresent());
	}

	// what each card is sent, in the order of reading it one command at a time, after SELECT, which has been done
	static final List<String> MTB_IN_ONE_RESPONSE = Arrays.asList("GET NEXT DATA", "INTERNAL AUTHENTICATE");

	static final List<String> MTB_IN_TWO_RESPONSES = Arrays.asList("GET NEXT DATA", "GET RESPONSE", "INTERNAL AUTHENTICATE");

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

	static List<String> withSelect(List<String> commands) {
		List<String> all = new ArrayList<>();
		all.add("SELECT");
		all.addAll(commands);
		return all;
	}

	// a factory for each card, with the same challenge as when it is read one command at a time
	static void assertSameExchangesAsReadingOneCommandAtATime(Supplier<Mts7BulkApduExchangesFactory> factory) throws Exception {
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

	// Not solved, and so what is tested is that the read is right, not that it is quick: the card says that it returns long responses, and rejects an extended
	// Le for both commands. The message has GET NEXT DATA with a short Le after the rejection, and the GET RESPONSE which was planned, with an extended Le,
	// which is rejected. The factory then asks for a short one after a command which was sent, so the card is read again from SELECT.
	static void assertReadAgainIfAnExtendedLeIsRejectedForGetNextDataAndGetResponse(Mts7BulkApduExchangesFactory factory) throws Exception {
		EmulatedMts7Card pristine = EmulatedMts7Card.newBuilder(issuer71).withExtendedLength(false).withExtendedLengthInformation(1000, 1000)
				.withGetMobileTicketBundle(bundle -> bundle.inParts(60)).build();
		EmulatedMts7Card card = pristine.copy();
		EmulatedMts7Card forOneAtATime = pristine.copy();
		Messages messages = new Messages(Mts7BulkExchange.withExtendedLength(Mts7BulkExchange.over(card), true));

		Mts7ApduExchanges exchanges = factory.createCard(messages, select(card));
		Mts7ApduExchanges oneAtATime = new Mts7ApduExchangesFactory(new Random(3)).createCard(Mts7Exchange.withExtendedLength(forOneAtATime, true), null);

		assertThat(names(exchanges)).containsExactlyElementsOf(names(oneAtATime));
		// the SELECT of the test, and the one which reads it again
		assertEquals(2, names(card.getCommands()).stream().filter("SELECT"::equals).count());
		assertVerified(exchanges);
	}
}
