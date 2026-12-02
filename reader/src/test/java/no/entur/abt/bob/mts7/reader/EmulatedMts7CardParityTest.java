package no.entur.abt.bob.mts7.reader;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;
import no.entur.abt.bob.mts7.test.emulator.Mts7CardResources;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.test.emulator.TestIssuer;
import no.entur.abt.bob.mts7.test.emulator.authenticate.AlwaysWrongLeInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.authenticate.EmptyInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.authenticate.IncompleteAskingForLeInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.authenticate.IncompleteInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.authenticate.LostInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.authenticate.RetriedInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.authenticate.SigningInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.authenticate.WrongLeInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.data.IncompleteGetApplicationRelatedData;
import no.entur.abt.bob.mts7.test.emulator.data.WrongLengthGetApplicationRelatedData;
import no.entur.abt.bob.mts7.test.emulator.mtb.IncompleteGetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.mtb.LostGetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.mtb.NullGetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.mtb.RetriedGetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.mtb.ValidGetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.mtb.WrongLeGetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.mtb.WrongLengthGetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.select.EmptySelectApplication;
import no.entur.abt.bob.mts7.test.emulator.select.IncompleteSelectApplication;
import no.entur.abt.bob.mts7.test.emulator.select.MalformedSelectApplication;
import no.entur.abt.bob.mts7.test.emulator.select.WithoutApplicationIdentifierSelectApplication;
import no.entur.abt.bob.mts7.test.emulator.select.WrongLeSelectApplication;
import no.entur.abt.bob.mts7.test.util.MockRandomFactory;
import no.entur.abt.bob.mts7.utils.ByteArrayHexStringConverter;

/**
 * The emulated card side by side with the scripted card of {@linkplain BlameShiftTest}, which answers with the responses of a recorded card: for every script
 * of that test, and the emulated card with the handlers which do the same, both cards are read on the backend and on the device, and what happens must be the
 * same. The recorded card is read with the challenge of its
 * recording and verified with the real issuer keys; the emulated card with a random challenge and the key of its own issuer.
 */

public class EmulatedMts7CardParityTest extends AbstractTest {

	// as in BlameShiftTest
	private static final byte[] SELECT = ByteArrayHexStringConverter
			.hexStringToByteArray("64296E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F660802020105020201029000");
	private static final byte[] APPLICATION_RELATED_DATA = ByteArrayHexStringConverter
			.hexStringToByteArray("6E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F660802020105020201029000");
	private static final byte[] MTB = ByteArrayHexStringConverter.hexStringToByteArray(
			"A26176426131617058F88358B1A663616C6765455332353663696964623130636B69646B31303A3230323330323133636D69766136636E6266703230323330363136543131303233365A6374706BA4636B74796245436363727665502D3235366178782B67524531454B772D63475F37415543306835372D54355759416E51634457597275374A776D4C476756666F6179782B706B516B6A56636832543264615F582D4B5368735141515A306A47485A483179775A47546456646236645141A05840A5D45B265A806B649F19432F05F91FAB5854AEAFCFC1B75A63072B88F2EB35BA5A7A3B53B5FC71A3C3DCC7727E9C8C9845F7DEF2756179D54D111E46E58C46039000");
	// of a challenge of zeroes
	private static final byte[] SIGNATURE = ByteArrayHexStringConverter.hexStringToByteArray(
			"DCC5F055C2B689A3D5FBAE8ABB9892FF6B0228D05AAA69BBA435324F1E9A6D900C2B6F8DC7D43DD2D9DF47847C7ADF786E99474102E2EA1E19EDF0177221FE349000");

	private static final byte[] SUCCESS = { (byte) 0x90, 0x00 };
	private static final byte[] WRONG_LENGTH = { 0x67, 0x00 };
	private static final byte[] MORE = { 0x61, 0x00 };
	private static final byte[] WRONG_LE = { 0x6C, 0x40 };
	// the card stops responding
	private static final byte[] LOST = {};

	private enum Command {
		SELECT_APPLICATION, GET_APPLICATION_RELATED_DATA, GET_MTB, GET_RESPONSE, INTERNAL_AUTHENTICATE
	}

	/**
	 * What the recorded card answers to a command: by the kind of command, and how many of that kind it has got; null to answer as a valid card.
	 */

	@FunctionalInterface
	private interface Script {
		byte[] answer(Command kind, int count);
	}

	/**
	 * What a card does: the script for the recorded card, and the emulated card with its handlers, built from its resources.
	 */

	private static class Scenario {
		private final String name;
		private final Script script;
		private final Function<Mts7CardResources, EmulatedMts7Card> card;

		Scenario(String name, Script script, Function<Mts7CardResources, EmulatedMts7Card> card) {
			this.name = name;
			this.script = script;
			this.card = card;
		}
	}

	/**
	 * The scripted card of BlameShiftTest: the responses of a recorded card, unless the script answers.
	 */

	private static class RecordedCard implements Mts7Exchange {

		private final Script script;
		private final Map<Command, Integer> counts = new EnumMap<>(Command.class);

		RecordedCard(Script script) {
			this.script = script;
		}

		@Override
		public byte[] getTagId() {
			return new byte[] { 1, 2, 3, 4 };
		}

		@Override
		public byte[] transceive(byte[] command) throws IOException {
			int ins = command[1] & 0xFF;
			Command kind;
			if (ins == 0xA4) {
				kind = Command.SELECT_APPLICATION;
			} else if (ins == 0xC0) {
				kind = Command.GET_RESPONSE;
			} else if (ins == 0x88) {
				kind = Command.INTERNAL_AUTHENTICATE;
			} else if (ins == 0xCA && command[2] == 0x00) {
				kind = Command.GET_APPLICATION_RELATED_DATA;
			} else {
				kind = Command.GET_MTB;
			}
			byte[] response = script.answer(kind, counts.merge(kind, 1, Integer::sum));
			if (response == LOST) {
				throw new IOException("Tag was lost");
			}
			if (response != null) {
				return response;
			}
			switch (kind) {
			case SELECT_APPLICATION:
				return SELECT;
			case GET_APPLICATION_RELATED_DATA:
				return APPLICATION_RELATED_DATA;
			case GET_MTB:
				return MTB;
			case INTERNAL_AUTHENTICATE:
				return SIGNATURE;
			default:
				return new byte[] { 0x6D, 0x00 };
			}
		}
	}

	private static byte[] hex(String hex) {
		return ByteArrayHexStringConverter.hexStringToByteArray(hex);
	}

	private static byte[] answer(Command kind, Command expected, byte[] response) {
		return kind == expected ? response : null;
	}

	/**
	 * The scripts of BlameShiftTest, with the handlers of the emulated card which do the same.
	 */

	private static List<Scenario> scenarios() {
		List<Scenario> scenarios = new ArrayList<>();

		scenarios.add(new Scenario("valid", (kind, count) -> null, resources -> EmulatedMts7Card.newBuilder(resources).build()));
		scenarios.add(new Scenario("MTB: wrong length, then accepts", (kind, count) -> kind == Command.GET_MTB && count == 1 ? WRONG_LENGTH : null,
				resources -> EmulatedMts7Card.newBuilder(resources).withGetMobileTicketBundle(new RetriedGetMobileTicketBundle(new ValidGetMobileTicketBundle(resources))).build()));
		scenarios.add(new Scenario("signature: wrong Le, then accepts",
				(kind, count) -> kind == Command.INTERNAL_AUTHENTICATE && count == 1 ? WRONG_LE : null,
				resources -> EmulatedMts7Card.newBuilder(resources).withInternalAuthenticate(new RetriedInternalAuthenticate(new SigningInternalAuthenticate(resources))).build()));

		scenarios.add(new Scenario("MTB: CBOR null", (kind, count) -> answer(kind, Command.GET_MTB, new byte[] { (byte) 0xF6, (byte) 0x90, 0x00 }),
				resources -> EmulatedMts7Card.newBuilder(resources).withGetMobileTicketBundle(new NullGetMobileTicketBundle()).build()));
		scenarios.add(new Scenario("MTB: wrong length to every length", (kind, count) -> answer(kind, Command.GET_MTB, WRONG_LENGTH),
				resources -> EmulatedMts7Card.newBuilder(resources).withGetMobileTicketBundle(new WrongLengthGetMobileTicketBundle()).build()));
		byte[] part = Arrays.copyOf(MTB, 102);
		part[100] = 0x61;
		part[101] = 0x00;
		scenarios.add(new Scenario("MTB: more, but not with any GET RESPONSE",
				(kind, count) -> kind == Command.GET_MTB ? part : answer(kind, Command.GET_RESPONSE, WRONG_LENGTH),
				resources -> EmulatedMts7Card.newBuilder(resources).withGetMobileTicketBundle(new IncompleteGetMobileTicketBundle(resources.getMobileTicketBundle(), 100)).build()));
		scenarios.add(new Scenario("MTB: wrong length to the Le asked for",
				(kind, count) -> kind == Command.GET_MTB ? (count == 1 ? WRONG_LE : WRONG_LENGTH) : null,
				resources -> EmulatedMts7Card.newBuilder(resources).withGetMobileTicketBundle(new WrongLeGetMobileTicketBundle()).build()));

		scenarios.add(new Scenario("signature: more, but not with any GET RESPONSE",
				(kind, count) -> kind == Command.INTERNAL_AUTHENTICATE ? MORE : answer(kind, Command.GET_RESPONSE, WRONG_LENGTH),
				resources -> EmulatedMts7Card.newBuilder(resources).withInternalAuthenticate(new IncompleteInternalAuthenticate()).build()));
		scenarios.add(new Scenario("signature: more, GET RESPONSE asks for a Le, then wrong length",
				(kind, count) -> kind == Command.INTERNAL_AUTHENTICATE ? MORE
						: kind == Command.GET_RESPONSE ? (count == 1 ? new byte[] { 0x6C, 0x10 } : WRONG_LENGTH) : null,
				resources -> EmulatedMts7Card.newBuilder(resources).withInternalAuthenticate(new IncompleteAskingForLeInternalAuthenticate()).build()));
		scenarios.add(new Scenario("signature: wrong length to the Le asked for",
				(kind, count) -> kind == Command.INTERNAL_AUTHENTICATE ? (count == 1 ? WRONG_LE : WRONG_LENGTH) : null,
				resources -> EmulatedMts7Card.newBuilder(resources).withInternalAuthenticate(new WrongLeInternalAuthenticate()).build()));
		scenarios.add(new Scenario("signature: wrong Le every time", (kind, count) -> answer(kind, Command.INTERNAL_AUTHENTICATE, WRONG_LE),
				resources -> EmulatedMts7Card.newBuilder(resources).withInternalAuthenticate(new AlwaysWrongLeInternalAuthenticate()).build()));
		scenarios.add(new Scenario("signature: empty", (kind, count) -> answer(kind, Command.INTERNAL_AUTHENTICATE, SUCCESS),
				resources -> EmulatedMts7Card.newBuilder(resources).withInternalAuthenticate(new EmptyInternalAuthenticate()).build()));

		scenarios.add(new Scenario("6E: not in SELECT, wrong length to GET DATA",
				(kind, count) -> kind == Command.SELECT_APPLICATION ? SUCCESS : answer(kind, Command.GET_APPLICATION_RELATED_DATA, WRONG_LENGTH),
				resources -> EmulatedMts7Card.newBuilder(resources).withSelectApplication(new EmptySelectApplication())
						.withGetApplicationRelatedData(new WrongLengthGetApplicationRelatedData()).build()));
		scenarios.add(new Scenario("6E: not in SELECT, more, but not with any GET RESPONSE",
				(kind, count) -> kind == Command.SELECT_APPLICATION ? SUCCESS
						: kind == Command.GET_APPLICATION_RELATED_DATA ? MORE : answer(kind, Command.GET_RESPONSE, WRONG_LENGTH),
				resources -> EmulatedMts7Card.newBuilder(resources).withSelectApplication(new EmptySelectApplication())
						.withGetApplicationRelatedData(new IncompleteGetApplicationRelatedData()).build()));

		for (String select : new String[] { "6400809000", "64026E059000" }) {
			scenarios.add(new Scenario("SELECT: malformed (" + select + "), made up for by GET DATA",
					(kind, count) -> answer(kind, Command.SELECT_APPLICATION, hex(select)),
					resources -> EmulatedMts7Card.newBuilder(resources).withSelectApplication(new MalformedSelectApplication(hex(select))).build()));
		}

		scenarios.add(new Scenario("6E without application identifier, then lost at the MTB",
				(kind, count) -> kind == Command.SELECT_APPLICATION ? hex("6E038A01009000") : answer(kind, Command.GET_MTB, LOST),
				resources -> EmulatedMts7Card.newBuilder(resources).withSelectApplication(new WithoutApplicationIdentifierSelectApplication())
						.withGetMobileTicketBundle(new LostGetMobileTicketBundle()).build()));
		scenarios.add(new Scenario("6E without application identifier, then lost at the signature",
				(kind, count) -> kind == Command.SELECT_APPLICATION ? hex("6E038A01009000") : answer(kind, Command.INTERNAL_AUTHENTICATE, LOST),
				resources -> EmulatedMts7Card.newBuilder(resources).withSelectApplication(new WithoutApplicationIdentifierSelectApplication())
						.withInternalAuthenticate(new LostInternalAuthenticate()).build()));
		scenarios.add(new Scenario("valid, then lost at the MTB", (kind, count) -> answer(kind, Command.GET_MTB, LOST),
				resources -> EmulatedMts7Card.newBuilder(resources).withGetMobileTicketBundle(new LostGetMobileTicketBundle()).build()));
		scenarios.add(new Scenario("valid, then lost at the signature", (kind, count) -> answer(kind, Command.INTERNAL_AUTHENTICATE, LOST),
				resources -> EmulatedMts7Card.newBuilder(resources).withInternalAuthenticate(new LostInternalAuthenticate()).build()));

		byte[] selectPart = new byte[18];
		selectPart[16] = 0x61;
		selectPart[17] = 0x10;
		scenarios.add(new Scenario("SELECT: more, but not with any GET RESPONSE; 6E from GET DATA",
				(kind, count) -> kind == Command.SELECT_APPLICATION ? selectPart : answer(kind, Command.GET_RESPONSE, WRONG_LENGTH),
				resources -> EmulatedMts7Card.newBuilder(resources).withSelectApplication(new IncompleteSelectApplication()).build()));
		scenarios.add(new Scenario("SELECT: more, but not with any GET RESPONSE; 6E not from GET DATA either",
				(kind, count) -> kind == Command.SELECT_APPLICATION ? selectPart
						: kind == Command.GET_RESPONSE || kind == Command.GET_APPLICATION_RELATED_DATA ? WRONG_LENGTH : null,
				resources -> EmulatedMts7Card.newBuilder(resources).withSelectApplication(new IncompleteSelectApplication())
						.withGetApplicationRelatedData(new WrongLengthGetApplicationRelatedData()).build()));
		scenarios.add(new Scenario("SELECT: wrong length to the Le asked for",
				(kind, count) -> kind == Command.SELECT_APPLICATION ? (count == 1 ? new byte[] { 0x6C, 0x10 } : WRONG_LENGTH) : null,
				resources -> EmulatedMts7Card.newBuilder(resources).withSelectApplication(new WrongLeSelectApplication()).build()));

		return scenarios;
	}

	private static TestIssuer issuer;
	private static ParticipantPublicKeys issuerKeys;

	@BeforeAll
	public static void createIssuer() throws Exception {
		issuer = TestIssuer.ec(10, "10:1");
		issuerKeys = EmulatedMts7CardReader.keys(issuer);
	}

	@Test
	public void testEmulatedCardDoesAsRecordedCard() throws Exception {
		List<String> differences = new ArrayList<>();

		for (Scenario scenario : scenarios()) {
			for (boolean device : new boolean[] { false, true }) {
				String recorded = EmulatedMts7CardReader.describe(readRecorded(scenario.script, device));
				String emulated = EmulatedMts7CardReader.describe(readEmulated(scenario.card, device));

				String row = String.format("%-70s | %-7s | %-70s | %-70s | %s", scenario.name, device ? "device" : "backend", recorded, emulated,
						recorded.equals(emulated) ? "same" : "DIFFERENT");
				if (!recorded.equals(emulated)) {
					differences.add(row);
				}
			}
		}

		// the rows which differ are in the failure
		assertEquals(new ArrayList<String>(), differences);
	}

	private Object readRecorded(Script script, boolean device) {
		// the recorded signature is of a challenge of zeroes
		RecordedCard card = new RecordedCard(script);
		if (device) {
			return EmulatedMts7CardReader.readOnDevice(card, participantPublicKeys, MockRandomFactory.newInstance(new byte[32]), executor);
		}
		return EmulatedMts7CardReader.readOnBackend(card, participantPublicKeys, MockRandomFactory.newInstance(new byte[32]));
	}

	private Object readEmulated(Function<Mts7CardResources, EmulatedMts7Card> emulated, boolean device) {
		// the resources of a valid card, and then the card with its handlers
		DefaultMts7Card card = new DefaultMts7Card(emulated.apply(Mts7CardResources.newBuilder(issuer).build()));
		if (device) {
			return EmulatedMts7CardReader.readOnDevice(card, issuerKeys, new SecureRandom(), executor);
		}
		return EmulatedMts7CardReader.readOnBackend(card, issuerKeys, new SecureRandom());
	}
}
