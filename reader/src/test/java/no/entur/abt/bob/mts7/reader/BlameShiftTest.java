package no.entur.abt.bob.mts7.reader;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.io.IOException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.UnableToSelectApplicationException;
import no.entur.abt.bob.mts7.api.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.core.exception.KeyPairInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.reader.processor.VerifyTrustChainMts7ProcessorFactory;
import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;
import no.entur.abt.bob.mts7.test.util.MockRandomFactory;
import no.entur.abt.bob.mts7.utils.ByteArrayHexStringConverter;

/**
 * A card which is not valid must not get the reader or the verifier blamed for that: cards which make the reader fail where they can, read on the device.
 */

public class BlameShiftTest extends AbstractTest {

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

	private static final String SELECT_APPLICATION = "SELECT";
	private static final String GET_APPLICATION_RELATED_DATA = "6E";
	private static final String GET_MTB = "MTB";
	private static final String GET_RESPONSE = "GET RESPONSE";
	private static final String INTERNAL_AUTHENTICATE = "INTERNAL AUTHENTICATE";

	/**
	 * What a card answers to a command: by the kind of command, and how many of that kind it has got; null to answer as a valid card.
	 */

	@FunctionalInterface
	private interface Script {
		byte[] answer(String kind, int count);
	}

	private static class ScriptedCard implements Mts7Exchange {

		private final Script script;
		private final Map<String, Integer> counts = new HashMap<>();

		ScriptedCard(Script script) {
			this.script = script;
		}

		@Override
		public byte[] getTagId() {
			return new byte[] { 1, 2, 3, 4 };
		}

		@Override
		public byte[] transceive(byte[] command) throws IOException {
			int ins = command[1] & 0xFF;
			String kind;
			if (ins == 0xA4) {
				kind = SELECT_APPLICATION;
			} else if (ins == 0xC0) {
				kind = GET_RESPONSE;
			} else if (ins == 0x88) {
				kind = INTERNAL_AUTHENTICATE;
			} else if (ins == 0xCA && command[2] == 0x00) {
				kind = GET_APPLICATION_RELATED_DATA;
			} else {
				kind = GET_MTB;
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

	/**
	 * Read and verify a card on the device.
	 *
	 * @return what was thrown, or null if the card was verified
	 */

	private Throwable read(Script script) throws Exception {
		InFlightMts7CardFactory factory = new InFlightMts7CardFactory(new VerifyTrustChainMts7ProcessorFactory(participantPublicKeys, executor),
				MockRandomFactory.newInstance(new byte[32]));
		try {
			InFlightMts7Card card = factory.create(new ScriptedCard(script), null);
			try {
				card.getMts7Card(5000);
			} finally {
				card.close();
			}
			return null;
		} catch (Exception e) {
			return e;
		}
	}

	private static byte[] answer(String kind, String expected, byte[] response) {
		return kind.equals(expected) ? response : null;
	}

	@Test
	public void testValidCardIsVerified() throws Exception {
		assertNull(read((kind, count) -> null));

		// a card which asks for other lengths, and then accepts them
		assertNull(read((kind, count) -> kind.equals(GET_MTB) && count == 1 ? WRONG_LENGTH : null));
		assertNull(read((kind, count) -> kind.equals(INTERNAL_AUTHENTICATE) && count == 1 ? WRONG_LE : null));
	}

	@Test
	public void testMobileTicketBundleWhichIsNullIsCardProblem() throws Exception {
		// CBOR null
		assertInstanceOf(InvalidCardMts7Exception.class, read((kind, count) -> answer(kind, GET_MTB, new byte[] { (byte) 0xF6, (byte) 0x90, 0x00 })));
	}

	@Test
	public void testCardWhichDoesNotReturnItsMobileTicketBundleIsToBlame() throws Exception {
		byte[] part = Arrays.copyOf(MTB, 102);
		part[100] = 0x61;
		part[101] = 0x00;

		// wrong length to every length
		assertInstanceOf(UnexpectedCardResponseException.class, read((kind, count) -> answer(kind, GET_MTB, WRONG_LENGTH)));
		// there is more, but not with any length of GET RESPONSE
		assertInstanceOf(UnexpectedCardResponseException.class, read((kind, count) -> kind.equals(GET_MTB) ? part : answer(kind, GET_RESPONSE, WRONG_LENGTH)));
		// wrong length to the Le which the card asked for
		assertInstanceOf(UnexpectedCardResponseException.class, read((kind, count) -> kind.equals(GET_MTB) ? (count == 1 ? WRONG_LE : WRONG_LENGTH) : null));
	}

	@Test
	public void testCardWhichDoesNotReturnItsSignatureIsToBlame() throws Exception {
		// as a cloned card would, to get around door 3

		// there is more, but not with any length of GET RESPONSE
		assertInstanceOf(UnexpectedCardResponseException.class,
				read((kind, count) -> kind.equals(INTERNAL_AUTHENTICATE) ? MORE : answer(kind, GET_RESPONSE, WRONG_LENGTH)));
		assertInstanceOf(UnexpectedCardResponseException.class, read((kind, count) -> kind.equals(INTERNAL_AUTHENTICATE) ? MORE
				: kind.equals(GET_RESPONSE) ? (count == 1 ? new byte[] { 0x6C, 0x10 } : WRONG_LENGTH) : null));
		// wrong length, or wrong Le again, to the Le which the card asked for
		assertInstanceOf(UnexpectedCardResponseException.class,
				read((kind, count) -> kind.equals(INTERNAL_AUTHENTICATE) ? (count == 1 ? WRONG_LE : WRONG_LENGTH) : null));
		assertInstanceOf(UnexpectedCardResponseException.class, read((kind, count) -> answer(kind, INTERNAL_AUTHENTICATE, WRONG_LE)));
		// a signature which is not one
		assertInstanceOf(KeyPairInvalidCardMts7Exception.class, read((kind, count) -> answer(kind, INTERNAL_AUTHENTICATE, SUCCESS)));
	}

	@Test
	public void testCardWhichDoesNotReturnItsApplicationRelatedDataIsToBlame() throws Exception {
		assertInstanceOf(UnexpectedCardResponseException.class,
				read((kind, count) -> kind.equals(SELECT_APPLICATION) ? SUCCESS : answer(kind, GET_APPLICATION_RELATED_DATA, WRONG_LENGTH)));
		assertInstanceOf(UnexpectedCardResponseException.class, read((kind, count) -> kind.equals(SELECT_APPLICATION) ? SUCCESS
				: kind.equals(GET_APPLICATION_RELATED_DATA) ? MORE : answer(kind, GET_RESPONSE, WRONG_LENGTH)));
	}

	@Test
	public void testMalformedSelectApplicationResponseIsMadeUpForByGetData() throws Exception {
		// not well-formed, so the reader retrieves the application-related data with GET DATA, which makes up for it
		for (String select : new String[] { "6400809000", "64026E059000" }) {
			assertNull(read((kind, count) -> answer(kind, SELECT_APPLICATION, ByteArrayHexStringConverter.hexStringToByteArray(select))), select);
		}
	}

	@Test
	public void testCardWithoutApplicationIdentifierIsToBlameAlsoWhenItStopsResponding() throws Exception {
		// application-related data without an application identifier, which the card cannot make up for, whatever it does after it
		byte[] select = ByteArrayHexStringConverter.hexStringToByteArray("6E038A01009000");
		for (String stop : new String[] { GET_MTB, INTERNAL_AUTHENTICATE }) {
			Throwable e = read((kind, count) -> kind.equals(SELECT_APPLICATION) ? select : answer(kind, stop, LOST));

			assertInstanceOf(InvalidCardMts7Exception.class, e, stop);
			assertInstanceOf(IOException.class, e.getSuppressed()[0], stop);
		}

		// a valid card which stops responding is not to blame
		assertInstanceOf(IOException.class, read((kind, count) -> answer(kind, GET_MTB, LOST)));
		assertInstanceOf(IOException.class, read((kind, count) -> answer(kind, INTERNAL_AUTHENTICATE, LOST)));
	}

	@Test
	public void testCardWhichDoesNotReturnTheRestOfItsSelectApplicationResponse() throws Exception {
		byte[] part = new byte[18];
		part[16] = 0x61;
		part[17] = 0x10;

		// only the application-related data is needed from it, which the card returns to GET DATA
		assertNull(read((kind, count) -> kind.equals(SELECT_APPLICATION) ? part : answer(kind, GET_RESPONSE, WRONG_LENGTH)));
		// or does not
		assertInstanceOf(UnexpectedCardResponseException.class, read((kind, count) -> kind.equals(SELECT_APPLICATION) ? part
				: kind.equals(GET_RESPONSE) || kind.equals(GET_APPLICATION_RELATED_DATA) ? WRONG_LENGTH : null));

		// wrong length to the Le which the card asked for
		assertInstanceOf(UnableToSelectApplicationException.class,
				read((kind, count) -> kind.equals(SELECT_APPLICATION) ? (count == 1 ? new byte[] { 0x6C, 0x10 } : WRONG_LENGTH) : null));
	}
}
