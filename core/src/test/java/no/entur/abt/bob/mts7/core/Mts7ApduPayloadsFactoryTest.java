package no.entur.abt.bob.mts7.core;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.Arrays;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.exception.InsufficientCardCommandsException;
import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.exception.MalformedCardResponseException;
import no.entur.abt.bob.mts7.api.exception.Mts7Exception;
import no.entur.abt.bob.mts7.api.exception.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.core.exception.MalformedCardCommandException;
import no.entur.abt.bob.mts7.core.exception.MissingCardCommandsException;
import no.entur.abt.bob.mts7.core.exception.UnexpectedCardCommandException;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.utils.ByteArrayHexStringConverter;

public class Mts7ApduPayloadsFactoryTest {

	public static final byte[] SELECT_BOB_COMMAND = new byte[] { 0x00, (byte) 0xA4, 0x04, 0x00, 0x06, (byte) 0xA0, 0x00, 0x00, 0x07, (byte) 0x81, 0x01 };

	public static final byte[] GET_DATA_COMMAND = new byte[] { 0x00, (byte) 0xCA, 0x7F, 0x21, 0x00, 0x00, 0x00 };

	public static final byte[] GET_NEXT_DATA_COMMAND = new byte[] { 0x00, (byte) 0xCC, 0x7F, 0x21, 0x00, 0x00, 0x00 };

	public static final byte[] GET_RESPONSE_COMMAND = new byte[] { 0x00, (byte) 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00 };

	public static final byte[] INTERNAL_AUTHENTICATE_COMMAND_PREFIX = new byte[] { 0x00, (byte) 0x88, 0x00, 0x00, 0x20 };

	public static final byte[] INTERNAL_AUTHENTICATE_COMMAND_POSTFIX = new byte[] { 0x00 };

	private Mts7ApduPayloadsFactory factory = new Mts7ApduPayloadsFactory();

	private static final byte[] SELECT_APPLICATION_RESPONSE = ByteArrayHexStringConverter
			.hexStringToByteArray("64296E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F660802020105020201029000");

	private static final byte[] GET_DATA_RESPONSE = ByteArrayHexStringConverter.hexStringToByteArray(
			"A26176426131617058F88358B1A663616C6765455332353663696964623130636B69646B31303A3230323330323133636D69766136636E6266703230323330363136543131303233365A6374706BA4636B74796245436363727665502D3235366178782B67524531454B772D63475F37415543306835372D54355759416E51634457597275374A776D4C476756666F6179782B706B516B6A56636832543264615F582D4B5368735141515A306A47485A483179775A47546456646236645141A05840A5D45B265A806B649F19432F05F91FAB5854AEAFCFC1B75A63072B88F2EB35BA5A7A3B53B5FC71A3C3DCC7727E9C8C9845F7DEF2756179D54D111E46E58C46039000");

	private static final byte[] SIGNATURE_RESPONSE = ByteArrayHexStringConverter.hexStringToByteArray(
			"DCC5F055C2B689A3D5FBAE8ABB9892FF6B0228D05AAA69BBA435324F1E9A6D900C2B6F8DC7D43DD2D9DF47847C7ADF786E99474102E2EA1E19EDF0177221FE349000");

	private static final byte[] CHALLENGE = new byte[32];

	// internal authenticate command with an all-zeroes challenge
	private static final byte[] INTERNAL_AUTHENTICATE_COMMAND = ByteArrayHexStringConverter
			.hexStringToByteArray("0088000020" + "0000000000000000000000000000000000000000000000000000000000000000" + "00");

	private static final byte[] NOT_SATISFIED = { (byte) 0x69, (byte) 0x85 };

	private static final byte[] FILE_NOT_FOUND = { (byte) 0x6A, (byte) 0x82 };

	private static final byte[] GET_RESPONSE_SHORT_COMMAND = { 0x00, (byte) 0xC0, 0x00, 0x00, 0x00 };

	@Test
	public void testParseSingleDataResponse() throws IOException, Mts7Exception {

		ByteArrayOutputStream bout = new ByteArrayOutputStream(128);
		bout.write(INTERNAL_AUTHENTICATE_COMMAND_PREFIX);
		byte[] challenge = ByteArrayHexStringConverter.hexStringToByteArray("0000000000000000000000000000000000000000000000000000000000000000");
		bout.write(challenge);
		bout.write(INTERNAL_AUTHENTICATE_COMMAND_POSTFIX);

		byte[] selectApplicationResponse = ByteArrayHexStringConverter
				.hexStringToByteArray("64296E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F660802020105020201029000");
		byte[] getNextDataResponse = ByteArrayHexStringConverter.hexStringToByteArray(
				"A26176426131617058F88358B1A663616C6765455332353663696964623130636B69646B31303A3230323330323133636D69766136636E6266703230323330363136543131303233365A6374706BA4636B74796245436363727665502D3235366178782B67524531454B772D63475F37415543306835372D54355759416E51634457597275374A776D4C476756666F6179782B706B516B6A56636832543264615F582D4B5368735141515A306A47485A483179775A47546456646236645141A05840A5D45B265A806B649F19432F05F91FAB5854AEAFCFC1B75A63072B88F2EB35BA5A7A3B53B5FC71A3C3DCC7727E9C8C9845F7DEF2756179D54D111E46E58C46039000");
		byte[] signatureResponse = ByteArrayHexStringConverter.hexStringToByteArray(
				"DCC5F055C2B689A3D5FBAE8ABB9892FF6B0228D05AAA69BBA435324F1E9A6D900C2B6F8DC7D43DD2D9DF47847C7ADF786E99474102E2EA1E19EDF0177221FE349000");

		Mts7ApduExchanges exchanges = new Mts7ApduExchanges();
		exchanges.add(SELECT_BOB_COMMAND, selectApplicationResponse);
		exchanges.add(GET_DATA_COMMAND, getNextDataResponse);
		exchanges.add(bout.toByteArray(), signatureResponse);

		Mts7ApduPayloads decoded = factory.createCard(exchanges);

		Mts7ApduPayloads binaryCard = new Mts7ApduPayloads();
		binaryCard.setSelectApplicationOutput(fromResponseApdu(selectApplicationResponse));
		binaryCard.setGetDataOutput(fromResponseApdu(getNextDataResponse));
		binaryCard.setInternalAuthenticateInput(challenge);
		binaryCard.setInternalAuthenticateOutput(fromResponseApdu(signatureResponse));

		assertEquals(decoded, binaryCard);
	}

	@Test
	public void testParseMultipleDataResponse() throws IOException, Mts7Exception {

		ByteArrayOutputStream bout = new ByteArrayOutputStream(128);
		bout.write(INTERNAL_AUTHENTICATE_COMMAND_PREFIX);
		byte[] challenge = ByteArrayHexStringConverter.hexStringToByteArray("0000000000000000000000000000000000000000000000000000000000000000");
		bout.write(challenge);
		bout.write(INTERNAL_AUTHENTICATE_COMMAND_POSTFIX);

		byte[] selectApplicationResponse = ByteArrayHexStringConverter
				.hexStringToByteArray("64296E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F660802020105020201029000");
		byte[] getNextDataResponse = ByteArrayHexStringConverter.hexStringToByteArray(
				"A26176426131617058F88358B1A663616C6765455332353663696964623130636B69646B31303A3230323330323133636D69766136636E6266703230323330363136543131303233365A6374706BA4636B74796245436363727665502D3235366178782B67524531454B772D63475F37415543306835372D54355759416E51634457597275374A776D4C476756666F6179782B706B516B6A56636832543264615F582D4B5368735141515A306A47485A483179775A47546456646236645141A05840A5D45B265A806B649F19432F05F91FAB5854AEAFCFC1B75A63072B88F2EB35BA5A7A3B53B5FC71A3C3DCC7727E9C8C9845F7DEF2756179D54D111E46E58C46039000");
		byte[] signatureResponse = ByteArrayHexStringConverter.hexStringToByteArray(
				"DCC5F055C2B689A3D5FBAE8ABB9892FF6B0228D05AAA69BBA435324F1E9A6D900C2B6F8DC7D43DD2D9DF47847C7ADF786E99474102E2EA1E19EDF0177221FE349000");

		Mts7ApduExchanges exchanges = new Mts7ApduExchanges();
		exchanges.add(SELECT_BOB_COMMAND, selectApplicationResponse);

		byte[] getNextDataPayload = fromResponseApdu(getNextDataResponse);

		int segments = 4;
		int segmentLength = getNextDataPayload.length / segments + getNextDataPayload.length % segments;

		int offset = 0;
		while (offset < getNextDataPayload.length) {

			int limit = Math.min(offset + segmentLength, getNextDataPayload.length);

			int length = limit - offset;

			byte[] payload = new byte[length + 2];
			System.arraycopy(getNextDataPayload, offset, payload, 0, length);

			boolean last = limit == getNextDataPayload.length;

			if (last) {
				payload[payload.length - 1] = 0x00;
				payload[payload.length - 2] = (byte) 0x90;
			} else {
				payload[payload.length - 1] = 0x00;
				payload[payload.length - 2] = (byte) 0x61;
			}

			if (offset == 0) {
				exchanges.add(GET_DATA_COMMAND, payload);
			} else {
				exchanges.add(GET_RESPONSE_COMMAND, payload);
			}

			offset += length;
		}

		exchanges.add(bout.toByteArray(), signatureResponse);

		assertEquals(6, exchanges.getExchanges().size());

		Mts7ApduPayloads decoded = factory.createCard(exchanges);

		Mts7ApduPayloads binaryCard = new Mts7ApduPayloads();
		binaryCard.setSelectApplicationOutput(fromResponseApdu(selectApplicationResponse));
		binaryCard.setGetDataOutput(fromResponseApdu(getNextDataResponse));
		binaryCard.setInternalAuthenticateInput(challenge);
		binaryCard.setInternalAuthenticateOutput(fromResponseApdu(signatureResponse));

		assertArrayEquals(decoded.getSelectApplicationOutput(), binaryCard.getSelectApplicationOutput());
		assertArrayEquals(decoded.getInternalAuthenticateInput(), binaryCard.getInternalAuthenticateInput());
		assertArrayEquals(decoded.getInternalAuthenticateOutput(), binaryCard.getInternalAuthenticateOutput());

		assertArrayEquals(decoded.getGetDataOutput(), binaryCard.getGetDataOutput());

		assertEquals(decoded, binaryCard);
	}

	// the get data response split in two, i.e. the first part says that there is more (61xx), the second is the rest

	private byte[] firstPart() {
		byte[] payload = fromResponseApdu(GET_DATA_RESPONSE);
		byte[] result = Arrays.copyOf(payload, payload.length / 2 + 2);
		result[result.length - 2] = 0x61;
		result[result.length - 1] = 0x00;
		return result;
	}

	private byte[] secondPart() {
		byte[] payload = fromResponseApdu(GET_DATA_RESPONSE);
		int split = payload.length / 2;
		byte[] result = new byte[payload.length - split + 2];
		System.arraycopy(payload, split, result, 0, payload.length - split);
		result[result.length - 2] = (byte) 0x90;
		result[result.length - 1] = 0x00;
		return result;
	}

	private Mts7ApduPayloads expectedPayloads() {
		Mts7ApduPayloads payloads = new Mts7ApduPayloads();
		payloads.setSelectApplicationOutput(fromResponseApdu(SELECT_APPLICATION_RESPONSE));
		payloads.setGetDataOutput(fromResponseApdu(GET_DATA_RESPONSE));
		payloads.setInternalAuthenticateInput(CHALLENGE);
		payloads.setInternalAuthenticateOutput(fromResponseApdu(SIGNATURE_RESPONSE));
		return payloads;
	}

	@Test
	public void testSplitResponseSanity() throws Exception {
		// guard the helpers used below
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, firstPart())
				.withExchange(GET_RESPONSE_COMMAND, secondPart())
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		Mts7ApduPayloads decoded = factory.createCard(exchanges);

		assertEquals(expectedPayloads(), decoded);
	}

	@Test
	public void testIgnoreUnsuccessfulInternalAuthenticateAfterGetData() throws Exception {
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, NOT_SATISFIED)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		Mts7ApduPayloads decoded = factory.createCard(exchanges);

		assertEquals(expectedPayloads(), decoded);
	}

	@Test
	public void testIgnoreUnsuccessfulInternalAuthenticateBeforeGetData() throws Exception {
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, NOT_SATISFIED)
				.withExchange(GET_NEXT_DATA_COMMAND, firstPart())
				.withExchange(GET_RESPONSE_COMMAND, secondPart())
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		Mts7ApduPayloads decoded = factory.createCard(exchanges);

		assertEquals(expectedPayloads(), decoded);
	}

	@Test
	public void testUnsuccessfulInternalAuthenticateIsNotGetData() {
		// nothing but an unsuccessful internal authenticate between select application and the final internal authenticate
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, NOT_SATISFIED)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertThrows(MissingCardCommandsException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testFailedGetResponseIsRejected() {
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, firstPart())
				.withExchange(GET_RESPONSE_COMMAND, FILE_NOT_FOUND)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		UnexpectedCardResponseException e = assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges));

		assertArrayEquals(GET_RESPONSE_COMMAND, e.getCommand());
		assertArrayEquals(FILE_NOT_FOUND, e.getResponse());
	}

	@Test
	public void testFailedGetResponseIsRejectedWhenFollowedByAnotherGetNextData() {
		// whether the failure is detected must not depend on what happens to follow the failed response
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, firstPart())
				.withExchange(GET_RESPONSE_COMMAND, FILE_NOT_FOUND)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		UnexpectedCardResponseException e = assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges));

		assertArrayEquals(GET_RESPONSE_COMMAND, e.getCommand());
		assertArrayEquals(FILE_NOT_FOUND, e.getResponse());
	}

	@Test
	public void testIncompleteResponseIsRejected() {
		// the card says there is more to get (61xx), but no get response follows: the reader did not retrieve it (MTS7, section 4.1.3)
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, firstPart())
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		InsufficientCardCommandsException e = assertThrows(InsufficientCardCommandsException.class, () -> factory.createCard(exchanges));

		assertArrayEquals(GET_NEXT_DATA_COMMAND, e.getCommand());
		assertArrayEquals(firstPart(), e.getResponse());
	}

	@Test
	public void testIncompleteResponseBeforeInternalAuthenticateIsReaderProblem() {
		// the card says there is more to get (61xx), but the reader goes on to internal authenticate
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, firstPart())
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		InsufficientCardCommandsException e = assertThrows(InsufficientCardCommandsException.class, () -> factory.createCard(exchanges));

		assertArrayEquals(GET_NEXT_DATA_COMMAND, e.getCommand());
		assertArrayEquals(firstPart(), e.getResponse());
	}

	@Test
	public void testFailedGetResponseInTheMiddleIsRejected() {
		// do not silently drop the data from a get response which failed
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, firstPart())
				.withExchange(GET_RESPONSE_COMMAND, FILE_NOT_FOUND)
				.withExchange(GET_RESPONSE_COMMAND, secondPart())
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		UnexpectedCardResponseException e = assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges));

		assertArrayEquals(FILE_NOT_FOUND, e.getResponse());
	}

	@Test
	public void testGetResponseAfterCompleteResponseIsRejected() {
		// get response is only valid when the previous response said there was more (61xx); do not append it to a complete response
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(GET_RESPONSE_COMMAND, secondPart())
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		UnexpectedCardCommandException e = assertThrows(UnexpectedCardCommandException.class, () -> factory.createCard(exchanges));

		assertArrayEquals(GET_RESPONSE_COMMAND, e.getCommand());
	}

	// exchanges which cannot be from a card are a problem with the reader, never a RuntimeException

	@Test
	public void testMissingExchangesAreReaderProblem() {
		assertThrows(MissingCardCommandsException.class, () -> factory.createCard(null));
		assertThrows(MissingCardCommandsException.class, () -> factory.createCard(new Mts7ApduExchanges()));
	}

	@Test
	public void testShortCommandIsReaderProblem() {
		for (byte[] command : new byte[][] { null, {}, { 0x00, (byte) 0xCA, 0x7F } }) {
			Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
					.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
					.withExchange(command, GET_DATA_RESPONSE)
					.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
					.build();

			MalformedCardCommandException e = assertThrows(MalformedCardCommandException.class, () -> factory.createCard(exchanges));
			assertTrue(e.getMessage().startsWith("Malformed command"), e.getMessage());
		}
	}

	@Test
	public void testShortResponseIsReaderProblem() {
		for (byte[] response : new byte[][] { null, {}, { (byte) 0x90 } }) {
			Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
					.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
					.withExchange(GET_DATA_COMMAND, response)
					.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
					.build();

			MalformedCardResponseException e = assertThrows(MalformedCardResponseException.class, () -> factory.createCard(exchanges));
			assertTrue(e.getMessage().startsWith("Malformed response"), e.getMessage());
		}
	}

	@Test
	public void testMissingExchangeIsReaderProblem() {
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();
		exchanges.getExchanges().add(1, null);

		assertThrows(MissingCardCommandsException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testMalformedInternalAuthenticateIsReaderProblem() {
		// says 32 bytes of data, but has 3
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("0088000020" + "000000");

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(command, SIGNATURE_RESPONSE)
				.build();

		MalformedCardCommandException e = assertThrows(MalformedCardCommandException.class, () -> factory.createCard(exchanges));
		assertEquals("Malformed command", e.getMessage());
	}

	@Test
	public void testChallengeWhichIsNotASha256HashIsReaderProblem() {
		// the challenge SHALL be a SHA-256 hash, i.e. 32 bytes (MTS7, section 4.1.4)
		for (int length : new int[] { 0, 16, 31, 33, 64 }) {
			StringBuilder hex = new StringBuilder("00880000");
			if (length > 0) {
				hex.append(String.format("%02X", length));
				for (int i = 0; i < length; i++) {
					hex.append("00");
				}
			}
			hex.append("00");
			byte[] command = ByteArrayHexStringConverter.hexStringToByteArray(hex.toString());

			Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
					.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
					.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
					.withExchange(command, SIGNATURE_RESPONSE)
					.build();

			MalformedCardCommandException e = assertThrows(MalformedCardCommandException.class, () -> factory.createCard(exchanges), "" + length);
			assertEquals("Challenge for internal authenticate of " + length + " bytes, not 32", e.getMessage());
		}
	}

	@Test
	public void testChallengeIsCheckedBeforeTheResponse() {
		// the card rejects a challenge of the wrong length (wrong length), but that is the fault of the reader
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("0088000010" + "00000000000000000000000000000000" + "00");
		byte[] wrongLength = { 0x67, 0x00 };

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(command, wrongLength)
				.build();

		assertThrows(MalformedCardCommandException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testUnexpectedResponseIsCardProblem() {
		// the card does not have the application
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, FILE_NOT_FOUND)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class, () -> factory.createCard(exchanges));
		assertInstanceOf(UnexpectedCardResponseException.class, e);
		assertEquals("Unexpected response from the card: status word 6A82", e.getMessage());
	}

	// every command is checked before the response of the card, as the card can only answer the command it got

	@Test
	public void testSelectOfAnotherApplicationIsReaderProblem() {
		byte[] selectOther = ByteArrayHexStringConverter.hexStringToByteArray("00A4040007A0000000041010");

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(selectOther, FILE_NOT_FOUND)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertThrows(UnexpectedCardCommandException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testSelectOfTheFullApplicationIdentifier() throws Exception {
		// it starts with the part which MTS7 selects
		byte[] select = ByteArrayHexStringConverter.hexStringToByteArray("00A4040010A0000007810101000A0000175F96B61D00");

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(select, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertNotNull(factory.createCard(exchanges));
	}

	@Test
	public void testInternalAuthenticateWithoutLeIsReaderProblem() {
		// the card would rightly not return the signature
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("0088000020" + "00".repeat(32));

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(command, new byte[] { (byte) 0x90, 0x00 })
				.build();

		MalformedCardCommandException e = assertThrows(MalformedCardCommandException.class, () -> factory.createCard(exchanges));
		assertTrue(e.getMessage().contains("without Le"), e.getMessage());
	}

	@Test
	public void testGetCommandsWithoutLeOrWithDataAreReaderProblem() {
		byte[] getDataWithoutLe = ByteArrayHexStringConverter.hexStringToByteArray("00CA7F21");
		byte[] getDataWithData = ByteArrayHexStringConverter.hexStringToByteArray("00CA7F210101");
		byte[] getResponseWithoutLe = ByteArrayHexStringConverter.hexStringToByteArray("00C00000");

		Mts7ApduExchanges withGetDataWithoutLe = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(getDataWithoutLe, new byte[] { (byte) 0x90, 0x00 })
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();
		assertThrows(MalformedCardCommandException.class, () -> factory.createCard(withGetDataWithoutLe));

		Mts7ApduExchanges withGetDataWithData = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(getDataWithData, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();
		assertThrows(MalformedCardCommandException.class, () -> factory.createCard(withGetDataWithData));
		// the card says that there was no more, so the rest of the MTB is missing because of the reader, not the card
		Mts7ApduExchanges withGetResponseWithoutLe = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, firstPart())
				.withExchange(getResponseWithoutLe, new byte[] { (byte) 0x90, 0x00 })
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();
		assertThrows(MalformedCardCommandException.class, () -> factory.createCard(withGetResponseWithoutLe));
	}

	@Test
	public void testCommandsWithoutLeWhichTheCardReturnedDataToAreAccepted() throws Exception {
		// the card is then checked like any other, so that a card which is not valid is not reported as a problem with the reader
		byte[] getDataWithoutLe = ByteArrayHexStringConverter.hexStringToByteArray("00CA7F21");
		byte[] getResponseWithoutLe = ByteArrayHexStringConverter.hexStringToByteArray("00C00000");
		byte[] internalAuthenticateWithoutLe = ByteArrayHexStringConverter.hexStringToByteArray("0088000020" + "00".repeat(32));

		Mts7ApduExchanges withGetDataWithoutLe = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(getDataWithoutLe, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();
		assertEquals(expectedPayloads(), factory.createCard(withGetDataWithoutLe));

		Mts7ApduExchanges withGetResponseWithoutLe = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, firstPart())
				.withExchange(getResponseWithoutLe, secondPart())
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();
		assertEquals(expectedPayloads(), factory.createCard(withGetResponseWithoutLe));

		Mts7ApduExchanges withInternalAuthenticateWithoutLe = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(internalAuthenticateWithoutLe, SIGNATURE_RESPONSE)
				.build();
		assertEquals(expectedPayloads(), factory.createCard(withInternalAuthenticateWithoutLe));
	}

	@Test
	public void testSelectedApplicationWhoseGetResponseIsRejectedIsReadOn() throws Exception {
		// The card selected the application (61xx), but rejects the lengths of GET RESPONSE. The readers then retrieve the application-related data
		// with GET DATA and read the card on, so the card must still be checked.
		byte[][] parts = split(SELECT_APPLICATION_RESPONSE, 16);
		byte[] wrongLength = { 0x67, 0x00 };
		byte[] getApplicationRelatedData = ByteArrayHexStringConverter.hexStringToByteArray("00CA006E00");
		byte[] applicationRelatedData = ByteArrayHexStringConverter
				.hexStringToByteArray("6E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F660802020105020201029000");

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, parts[0])
				.withExchange(GET_RESPONSE_SHORT_COMMAND, wrongLength)
				.withExchange(getApplicationRelatedData, applicationRelatedData)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();
		Mts7ApduPayloads payloads = factory.createCard(exchanges);

		assertFalse(payloads.hasSelectApplicationOutput());
		assertArrayEquals(GET_RESPONSE_SHORT_COMMAND,
				assertInstanceOf(InsufficientCardCommandsException.class, payloads.getSelectApplicationProblem()).getCommand());
		assertArrayEquals(fromResponseApdu(applicationRelatedData), payloads.getApplicationRelatedDataOutput());
		assertArrayEquals(fromResponseApdu(GET_DATA_RESPONSE), payloads.getGetDataOutput());
		assertArrayEquals(fromResponseApdu(SIGNATURE_RESPONSE), payloads.getInternalAuthenticateOutput());

		// and the card is to blame if it does not return the application-related data to GET DATA either
		Mts7ApduExchanges applicationRelatedDataRejected = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, parts[0])
				.withExchange(GET_RESPONSE_SHORT_COMMAND, wrongLength)
				.withExchange(getApplicationRelatedData, wrongLength)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();
		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(applicationRelatedDataRejected));

		// a card which did not say that there is more has not selected the application
		byte[] extendedSelect = ByteArrayHexStringConverter.hexStringToByteArray("00A40400000006A000000781010000");

		Mts7ApduExchanges extendedSelectRejected = Mts7ApduExchanges.newBuilder()
				.withExchange(extendedSelect, wrongLength)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();
		assertThrows(InsufficientCardCommandsException.class, () -> factory.createCard(extendedSelectRejected));
	}

	@Test
	public void testEachMissingResponseHasItsOwnReaderProblem() throws Exception {
		byte[][] parts = split(SELECT_APPLICATION_RESPONSE, 16);
		byte[] wrongLe = { 0x6C, 0x40 };

		// neither the rest of the select application response nor the signature was retrieved
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, parts[0])
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, wrongLe)
				.build();

		Mts7ApduPayloads payloads = factory.createCard(exchanges);

		assertArrayEquals(SELECT_BOB_COMMAND, assertInstanceOf(InsufficientCardCommandsException.class, payloads.getSelectApplicationProblem()).getCommand());
		assertArrayEquals(INTERNAL_AUTHENTICATE_COMMAND,
				assertInstanceOf(InsufficientCardCommandsException.class, payloads.getInternalAuthenticateProblem()).getCommand());
		assertFalse(payloads.hasApplicationRelatedDataProblem());
		// the first one
		assertSame(payloads.getSelectApplicationProblem(), payloads.getReaderProblem());
	}

	@Test
	public void testContinueWithoutDataIsMore() throws Exception {
		// 61xx means that there is more, also with no data in this part of the response
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, new byte[] { 0x61, 0x00 })
				.withExchange(GET_RESPONSE_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		Mts7ApduPayloads payloads = factory.createCard(exchanges);

		assertArrayEquals(fromResponseApdu(GET_DATA_RESPONSE), payloads.getGetDataOutput());
	}

	@Test
	public void testNoNextMobileTicketBundle() throws Exception {
		// a reader which looks for more than the first MTB gets referenced data not found (MTS7 section 4.1.2)
		byte[] notFound = { 0x6A, (byte) 0x88 };
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, notFound)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		Mts7ApduPayloads payloads = factory.createCard(exchanges);

		assertArrayEquals(fromResponseApdu(GET_DATA_RESPONSE), payloads.getGetDataOutput());
	}

	@Test
	public void testNoMobileTicketBundleIsCardProblem() {
		// the card MUST have at least one MTB (MTS7 section 3.1.5)
		byte[] notFound = { 0x6A, (byte) 0x88 };

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, notFound)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testFirstMobileTicketBundleIsKept() throws Exception {
		// the card is authenticated with the public key of the first MTB (MTS7 appendix A)
		byte[] other = ByteArrayHexStringConverter.hexStringToByteArray("A09000");
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, other)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		Mts7ApduPayloads payloads = factory.createCard(exchanges);

		assertArrayEquals(fromResponseApdu(GET_DATA_RESPONSE), payloads.getGetDataOutput());
	}

	@Test
	public void testApplicationRelatedDataFromGetData() throws Exception {
		// the card need not return it in the select application response (MTS7 section 4.1.1)
		byte[] getApplicationRelatedData = ByteArrayHexStringConverter.hexStringToByteArray("00CA006E00");
		byte[] applicationRelatedData = ByteArrayHexStringConverter
				.hexStringToByteArray("6E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F660802020105020201029000");

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, new byte[] { (byte) 0x90, 0x00 })
				.withExchange(getApplicationRelatedData, applicationRelatedData)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();
		Mts7ApduPayloads payloads = factory.createCard(exchanges);

		assertEquals(0, payloads.getSelectApplicationOutput().length);
		assertArrayEquals(fromResponseApdu(applicationRelatedData), payloads.getApplicationRelatedDataOutput());
		assertArrayEquals(fromResponseApdu(GET_DATA_RESPONSE), payloads.getGetDataOutput());

		// which the card must have
		Mts7ApduExchanges applicationRelatedDataNotFound = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, new byte[] { (byte) 0x90, 0x00 })
				.withExchange(getApplicationRelatedData, new byte[] { 0x6A, (byte) 0x88 })
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();
		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(applicationRelatedDataNotFound));
	}

	// every response may come in parts (MTS7 section 2.1), and the card may ask for a command again with another Le

	/**
	 * Split a response in two: the first part says that there is more (61xx), the second is the rest
	 */

	private static byte[][] split(byte[] response, int length) {
		byte[] first = new byte[length + 2];
		System.arraycopy(response, 0, first, 0, length);
		first[length] = 0x61;
		first[length + 1] = (byte) (response.length - 2 - length);
		return new byte[][] { first, Arrays.copyOfRange(response, length, response.length) };
	}

	@Test
	public void testSelectApplicationResponseInParts() throws Exception {
		byte[][] parts = split(SELECT_APPLICATION_RESPONSE, 16);

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, parts[0])
				.withExchange(GET_RESPONSE_SHORT_COMMAND, parts[1])
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();
		Mts7ApduPayloads payloads = factory.createCard(exchanges);

		assertEquals(expectedPayloads(), payloads);

		// the reader did not retrieve the rest, which is reported once the card has been checked
		Mts7ApduExchanges restNotRetrieved = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, parts[0])
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();
		Mts7ApduPayloads incomplete = factory.createCard(restNotRetrieved);
		assertFalse(incomplete.hasSelectApplicationOutput());
		assertArrayEquals(SELECT_BOB_COMMAND, assertInstanceOf(InsufficientCardCommandsException.class, incomplete.getReaderProblem()).getCommand());
		assertArrayEquals(fromResponseApdu(GET_DATA_RESPONSE), incomplete.getGetDataOutput());
		assertArrayEquals(fromResponseApdu(SIGNATURE_RESPONSE), incomplete.getInternalAuthenticateOutput());
	}

	@Test
	public void testInternalAuthenticateResponseInParts() throws Exception {
		byte[][] parts = split(SIGNATURE_RESPONSE, 32);

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, parts[0])
				.withExchange(GET_RESPONSE_SHORT_COMMAND, parts[1])
				.build();
		Mts7ApduPayloads payloads = factory.createCard(exchanges);

		assertEquals(expectedPayloads(), payloads);

		// the reader did not retrieve the rest, which is reported once the card has been checked at door 2
		Mts7ApduExchanges restNotRetrieved = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, parts[0])
				.build();
		Mts7ApduPayloads incomplete = factory.createCard(restNotRetrieved);
		assertFalse(incomplete.hasInternalAuthenticateOutput());
		assertArrayEquals(INTERNAL_AUTHENTICATE_COMMAND, assertInstanceOf(InsufficientCardCommandsException.class, incomplete.getReaderProblem()).getCommand());
		assertArrayEquals(fromResponseApdu(GET_DATA_RESPONSE), incomplete.getGetDataOutput());

		// the card fails to return the rest
		Mts7ApduExchanges restNotReturned = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, parts[0])
				.withExchange(GET_RESPONSE_SHORT_COMMAND, NOT_SATISFIED)
				.build();
		UnexpectedCardResponseException failed = assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(restNotReturned));
		assertArrayEquals(GET_RESPONSE_SHORT_COMMAND, failed.getCommand());
	}

	@Test
	public void testWrongLengthToExtendedLengthIsSentAgain() throws Exception {
		// a card need not support extended length (MTS7 section 3.1.4)
		byte[] wrongLength = { 0x67, 0x00 };
		byte[][] parts = split(SIGNATURE_RESPONSE, 32);
		byte[] extendedInternalAuthenticate = ByteArrayHexStringConverter.hexStringToByteArray("00880000000020" + "00".repeat(32) + "0000");

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, firstPart())
				.withExchange(GET_RESPONSE_COMMAND, wrongLength)
				.withExchange(GET_RESPONSE_SHORT_COMMAND, secondPart())
				.withExchange(extendedInternalAuthenticate, wrongLength)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, parts[0])
				.withExchange(GET_RESPONSE_COMMAND, wrongLength)
				.withExchange(GET_RESPONSE_SHORT_COMMAND, parts[1])
				.build();
		Mts7ApduPayloads payloads = factory.createCard(exchanges);
		assertEquals(expectedPayloads(), payloads);

		// not sent again: internal authenticate is reported once the card has been checked at door 2, get response at once, as the MTB is missing
		Mts7ApduExchanges internalAuthenticateNotSentAgain = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(extendedInternalAuthenticate, wrongLength)
				.build();
		Mts7ApduPayloads incomplete = factory.createCard(internalAuthenticateNotSentAgain);
		assertArrayEquals(extendedInternalAuthenticate, assertInstanceOf(InsufficientCardCommandsException.class, incomplete.getReaderProblem()).getCommand());

		Mts7ApduExchanges getResponseNotSentAgain = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, firstPart())
				.withExchange(GET_RESPONSE_COMMAND, wrongLength)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();
		assertThrows(InsufficientCardCommandsException.class, () -> factory.createCard(getResponseNotSentAgain));

		// a short Le which is rejected and sent again is not held against the card if it then returns the data
		byte[] getNextDataShort = { 0x00, (byte) 0xCC, 0x7F, 0x21, 0x00 };

		Mts7ApduExchanges shortLeSentAgain = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(getNextDataShort, wrongLength)
				.withExchange(getNextDataShort, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();
		assertEquals(expectedPayloads(), factory.createCard(shortLeSentAgain));
	}

	@Test
	public void testWrongLengthWithNoOtherLengthsLeftIsCardProblem() throws Exception {
		// A card which rejects a short Le of 00 as the last thing cannot be read, so it must not get away with blaming the reader for that.
		byte[] wrongLength = { 0x67, 0x00 };
		byte[] more = { 0x61, 0x00 };
		byte[] getNextDataShort = { 0x00, (byte) 0xCC, 0x7F, 0x21, 0x00 };
		byte[] getApplicationRelatedData = ByteArrayHexStringConverter.hexStringToByteArray("00CA006E00");
		byte[] empty = { (byte) 0x90, 0x00 };

		// the MTB: to every length, and to GET RESPONSE with every length
		Mts7ApduExchanges mobileTicketBundleRejected = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, wrongLength)
				.withExchange(getNextDataShort, wrongLength)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();
		assertArrayEquals(getNextDataShort,
				assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(mobileTicketBundleRejected)).getCommand());

		Mts7ApduExchanges getResponseRejected = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, firstPart())
				.withExchange(GET_RESPONSE_COMMAND, wrongLength)
				.withExchange(GET_RESPONSE_SHORT_COMMAND, wrongLength)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();
		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(getResponseRejected));

		// the signature, as a cloned card would to get around door 3
		Mts7ApduExchanges signatureRejected = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, more)
				.withExchange(GET_RESPONSE_SHORT_COMMAND, wrongLength)
				.build();
		assertArrayEquals(GET_RESPONSE_SHORT_COMMAND,
				assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(signatureRejected)).getCommand());

		// the application-related data
		Mts7ApduExchanges applicationRelatedDataRejected = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, empty)
				.withExchange(getApplicationRelatedData, wrongLength)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();
		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(applicationRelatedDataRejected));

		// a reader which stopped at the extended length is still to blame
		Mts7ApduExchanges signatureStoppedAtExtendedLength = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, more)
				.withExchange(GET_RESPONSE_COMMAND, wrongLength)
				.build();
		assertInstanceOf(InsufficientCardCommandsException.class, factory.createCard(signatureStoppedAtExtendedLength).getInternalAuthenticateProblem());

		Mts7ApduExchanges mobileTicketBundleStoppedAtExtendedLength = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, wrongLength)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();
		assertThrows(InsufficientCardCommandsException.class, () -> factory.createCard(mobileTicketBundleStoppedAtExtendedLength));
	}

	@Test
	public void testWrongLengthToTheLengthsOfTheExamplesIsCardProblem() {
		// select application with a short Le of 00 (MTS7 section 4.1.1) or without Le (appendix A), and internal authenticate with a short Le of 00 (section
		// 4.1.4)
		byte[] wrongLength = { 0x67, 0x00 };
		byte[] selectWithLe = ByteArrayHexStringConverter.hexStringToByteArray("00A4040006A00000078101" + "00");

		Mts7ApduExchanges selectWithoutLeRejected = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, wrongLength)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();
		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(selectWithoutLeRejected));

		Mts7ApduExchanges selectWithLeRejected = Mts7ApduExchanges.newBuilder()
				.withExchange(selectWithLe, wrongLength)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();
		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(selectWithLeRejected));

		Mts7ApduExchanges internalAuthenticateRejected = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, wrongLength)
				.build();
		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(internalAuthenticateRejected));

		// but not with another Le
		byte[] selectWithOtherLe = ByteArrayHexStringConverter.hexStringToByteArray("00A4040006A00000078101" + "10");

		Mts7ApduExchanges selectWithOtherLeRejected = Mts7ApduExchanges.newBuilder()
				.withExchange(selectWithOtherLe, wrongLength)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();
		assertThrows(InsufficientCardCommandsException.class, () -> factory.createCard(selectWithOtherLeRejected));
	}

	@Test
	public void testWrongLeIsSentAgain() throws Exception {
		// the card asks for the exact Le (ISO/IEC 7816-4 section 5.6)
		int length = SIGNATURE_RESPONSE.length - 2;
		byte[] wrongLe = { 0x6C, (byte) length };
		byte[] exactLe = ByteArrayHexStringConverter.hexStringToByteArray("0088000020" + "00".repeat(32) + String.format("%02X", length));

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, wrongLe)
				.withExchange(exactLe, SIGNATURE_RESPONSE)
				.build();
		Mts7ApduPayloads payloads = factory.createCard(exchanges);
		assertEquals(expectedPayloads(), payloads);

		// also to select application and get next data
		Mts7ApduExchanges selectAndGetNextDataSentAgain = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, new byte[] { 0x6C, 0x2B })
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, new byte[] { 0x6C, 0x00 })
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();
		payloads = factory.createCard(selectAndGetNextDataSentAgain);
		assertEquals(expectedPayloads(), payloads);

		// not sent again: internal authenticate is reported once the card has been checked at door 2, select application at once, as the card did not
		// execute it
		Mts7ApduExchanges internalAuthenticateNotSentAgain = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, wrongLe)
				.build();
		Mts7ApduPayloads incomplete = factory.createCard(internalAuthenticateNotSentAgain);
		assertArrayEquals(wrongLe, assertInstanceOf(InsufficientCardCommandsException.class, incomplete.getReaderProblem()).getResponse());

		// a card which asks for another Le, although it was sent the one which it asked for, is to blame
		Mts7ApduExchanges wrongLeAgain = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, wrongLe)
				.withExchange(exactLe, wrongLe)
				.build();
		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(wrongLeAgain));

		Mts7ApduExchanges wrongLengthAgain = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, wrongLe)
				.withExchange(exactLe, new byte[] { 0x67, 0x00 })
				.build();
		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(wrongLengthAgain));

		Mts7ApduExchanges selectNotSentAgain = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, new byte[] { 0x6C, 0x2B })
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();
		assertThrows(InsufficientCardCommandsException.class, () -> factory.createCard(selectNotSentAgain));
	}

	@Test
	public void testRejectedSelectOfTheFullApplicationIdentifierIsReaderProblem() {
		// only the 6 bytes of the RID and the application are submitted (MTS7 section 4.1.1), and the card need not have an application by a longer name
		byte[] select = ByteArrayHexStringConverter.hexStringToByteArray("00A4040010A0000007810101000A0000175F96B61D00");

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(select, FILE_NOT_FOUND)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		MalformedCardCommandException e = assertThrows(MalformedCardCommandException.class, () -> factory.createCard(exchanges));
		assertTrue(e.getMessage().contains("16 bytes, not 6"), e.getMessage());
	}

	@Test
	public void testRejectedInternalAuthenticateWithShortLeIsReaderProblem() throws Exception {
		// an Le for less than an RSA signature, which the card may not be able to return its signature within
		byte[] shortLe = ByteArrayHexStringConverter.hexStringToByteArray("0088000020" + "00".repeat(32) + "40");

		Mts7ApduExchanges shortLeRejected = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(shortLe, NOT_SATISFIED)
				.build();
		MalformedCardCommandException e = assertThrows(MalformedCardCommandException.class, () -> factory.createCard(shortLeRejected));
		assertTrue(e.getMessage().contains("Le for 64 bytes"), e.getMessage());

		// accepted by the card
		Mts7ApduExchanges shortLeAccepted = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(shortLe, SIGNATURE_RESPONSE)
				.build();
		assertEquals(expectedPayloads(), factory.createCard(shortLeAccepted));

		// with an Le of 00, as in MTS7, the card is to blame
		Mts7ApduExchanges leOf00Rejected = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, NOT_SATISFIED)
				.build();
		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(leOf00Rejected));

		// as with the Le which the card asked for
		Mts7ApduExchanges askedForLeRejected = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, new byte[] { 0x6C, 0x40 })
				.withExchange(shortLe, NOT_SATISFIED)
				.build();
		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(askedForLeRejected));
		// but not with another Le than the card asked for
		Mts7ApduExchanges otherLeRejected = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, new byte[] { 0x6C, 0x48 })
				.withExchange(shortLe, NOT_SATISFIED)
				.build();
		assertThrows(MalformedCardCommandException.class, () -> factory.createCard(otherLeRejected));
	}

	@Test
	public void testCardWhichKeepsSayingThereIsMoreIsCardProblem() throws Exception {
		// as many GET RESPONSE commands as the readers in this library send, after which the card is to blame
		byte[] more = { 0x61, 0x00 };
		Mts7ApduExchanges.Builder builder = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, more);
		for (int i = 0; i < Mts7ApduPayloadsFactory.MAXIMUM_GET_RESPONSE_COMMANDS; i++) {
			builder.withExchange(GET_RESPONSE_COMMAND, more);
		}
		Mts7ApduExchanges exchanges = builder
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testReaderWhichStopsBeforeTheLastGetResponseIsReaderProblem() throws Exception {
		// one GET RESPONSE less than the readers in this library send, so the reader stopped too early
		byte[] more = { 0x61, 0x00 };
		Mts7ApduExchanges.Builder builder = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, more);
		for (int i = 0; i < Mts7ApduPayloadsFactory.MAXIMUM_GET_RESPONSE_COMMANDS - 1; i++) {
			builder.withExchange(GET_RESPONSE_COMMAND, more);
		}
		Mts7ApduExchanges exchanges = builder
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertThrows(InsufficientCardCommandsException.class, () -> factory.createCard(exchanges));
	}

	public byte[] fromResponseApdu(byte[] response) {
		byte[] payload = new byte[response.length - 2];
		System.arraycopy(response, 0, payload, 0, payload.length);
		return payload;
	}

}
