package no.entur.abt.bob.mts7.core;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.io.ByteArrayOutputStream;
import java.io.IOException;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.exception.Mts7Exception;
import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;

public class LenientMts7ApduPayloadsFactoryTest {

	public static final byte[] SELECT_BOB_COMMAND = new byte[] { 0x00, (byte) 0xA4, 0x04, 0x00, 0x06, (byte) 0xA0, 0x00, 0x00, 0x07, (byte) 0x81, 0x01 };
	public static final byte[] GET_DATA_COMMAND = new byte[] { 0x00, (byte) 0xCA, 0x7F, 0x21, 0x00, 0x00, 0x00 };
	public static final byte[] GET_NEXT_DATA_COMMAND = new byte[] { 0x00, (byte) 0xCC, 0x7F, 0x21, 0x00, 0x00, 0x00 };
	public static final byte[] GET_RESPONSE_COMMAND = new byte[] { 0x00, (byte) 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00 };
	public static final byte[] INTERNAL_AUTHENTICATE_COMMAND_PREFIX = new byte[] { 0x00, (byte) 0x88, 0x00, 0x00, 0x20 };
	public static final byte[] INTERNAL_AUTHENTICATE_COMMAND_POSTFIX = new byte[] { 0x00 };

	private LenientMts7ApduPayloadsFactory factory = new LenientMts7ApduPayloadsFactory();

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

	public byte[] fromResponseApdu(byte[] response) {
		byte[] payload = new byte[response.length - 2];
		System.arraycopy(response, 0, payload, 0, payload.length);
		return payload;
	}

	@Test
	public void testMissingInternalAuthenticate() throws IOException, Mts7Exception {

		byte[] selectApplicationResponse = ByteArrayHexStringConverter
				.hexStringToByteArray("64296E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F660802020105020201029000");
		byte[] getNextDataResponse = ByteArrayHexStringConverter.hexStringToByteArray(
				"A26176426131617058F88358B1A663616C6765455332353663696964623130636B69646B31303A3230323330323133636D69766136636E6266703230323330363136543131303233365A6374706BA4636B74796245436363727665502D3235366178782B67524531454B772D63475F37415543306835372D54355759416E51634457597275374A776D4C476756666F6179782B706B516B6A56636832543264615F582D4B5368735141515A306A47485A483179775A47546456646236645141A05840A5D45B265A806B649F19432F05F91FAB5854AEAFCFC1B75A63072B88F2EB35BA5A7A3B53B5FC71A3C3DCC7727E9C8C9845F7DEF2756179D54D111E46E58C46039000");

		Mts7ApduExchanges exchanges = new Mts7ApduExchanges();
		exchanges.add(SELECT_BOB_COMMAND, selectApplicationResponse);
		exchanges.add(GET_DATA_COMMAND, getNextDataResponse);

		Mts7ApduPayloads decoded = factory.createCard(exchanges);

		Mts7ApduPayloads binaryCard = new Mts7ApduPayloads();
		binaryCard.setSelectApplicationOutput(fromResponseApdu(selectApplicationResponse));
		binaryCard.setGetDataOutput(fromResponseApdu(getNextDataResponse));

		assertEquals(decoded, binaryCard);
	}

	@Test
	public void testMissingGetNextData() throws IOException, Mts7Exception {

		byte[] selectApplicationResponse = ByteArrayHexStringConverter
				.hexStringToByteArray("64296E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F660802020105020201029000");

		Mts7ApduExchanges exchanges = new Mts7ApduExchanges();
		exchanges.add(SELECT_BOB_COMMAND, selectApplicationResponse);

		Mts7ApduPayloads decoded = factory.createCard(exchanges);

		Mts7ApduPayloads binaryCard = new Mts7ApduPayloads();
		binaryCard.setSelectApplicationOutput(fromResponseApdu(selectApplicationResponse));

		assertEquals(decoded, binaryCard);
	}

	// the application-related data, which a reader asks for when the select application response does not have it

	@Test
	public void testGetApplicationRelatedData() throws Exception {
		Mts7ApduExchanges exchanges = new Mts7ApduExchanges();
		exchanges.add(SELECT_BOB_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("9000"));
		exchanges.add(ByteArrayHexStringConverter.hexStringToByteArray("00CA006E00"),
				ByteArrayHexStringConverter.hexStringToByteArray("6E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F660802020105020201029000"));

		Mts7ApduPayloads decoded = factory.createCard(exchanges);

		assertArrayEquals(
				ByteArrayHexStringConverter.hexStringToByteArray("6E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F66080202010502020102"),
				decoded.getApplicationRelatedDataOutput());
		assertArrayEquals(new byte[0], decoded.getSelectApplicationOutput());
		// it is not the MTB
		assertFalse(decoded.hasGetDataOutput());
	}

	@Test
	public void testGetApplicationRelatedDataInParts() throws Exception {
		Mts7ApduExchanges exchanges = new Mts7ApduExchanges();
		exchanges.add(SELECT_BOB_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("9000"));
		exchanges.add(ByteArrayHexStringConverter.hexStringToByteArray("00CA006E00"),
				ByteArrayHexStringConverter.hexStringToByteArray("6E274F10A00000078101" + "611F"));
		exchanges.add(ByteArrayHexStringConverter.hexStringToByteArray("00C0000000"),
				ByteArrayHexStringConverter.hexStringToByteArray("01000A0000175F96B61D7A0593030000248A01007F66080202010502020102" + "9000"));

		Mts7ApduPayloads decoded = factory.createCard(exchanges);

		assertArrayEquals(
				ByteArrayHexStringConverter.hexStringToByteArray("6E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F66080202010502020102"),
				decoded.getApplicationRelatedDataOutput());
	}

	// the first MTB is the certificate of the card

	@Test
	public void testFirstOfTwoMobileTicketBundles() throws Exception {
		Mts7ApduExchanges exchanges = new Mts7ApduExchanges();
		exchanges.add(SELECT_BOB_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("9000"));
		exchanges.add(GET_NEXT_DATA_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("A1617601" + "9000"));
		exchanges.add(GET_NEXT_DATA_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("A1617602" + "9000"));

		Mts7ApduPayloads decoded = factory.createCard(exchanges);

		assertArrayEquals(ByteArrayHexStringConverter.hexStringToByteArray("A1617601"), decoded.getGetDataOutput());
	}

	@Test
	public void testMobileTicketBundleFollowedByNoNext() throws Exception {
		Mts7ApduExchanges exchanges = new Mts7ApduExchanges();
		exchanges.add(SELECT_BOB_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("9000"));
		exchanges.add(GET_NEXT_DATA_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("A1617601" + "9000"));
		exchanges.add(GET_NEXT_DATA_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("6A88"));

		Mts7ApduPayloads decoded = factory.createCard(exchanges);

		assertArrayEquals(ByteArrayHexStringConverter.hexStringToByteArray("A1617601"), decoded.getGetDataOutput());
	}

	@Test
	public void testMobileTicketBundleAfterOneWhichTheCardDidNotReturn() throws Exception {
		// the first which the card returned
		Mts7ApduExchanges exchanges = new Mts7ApduExchanges();
		exchanges.add(SELECT_BOB_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("9000"));
		exchanges.add(GET_NEXT_DATA_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("6700"));
		exchanges.add(GET_NEXT_DATA_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("A1617602" + "9000"));

		Mts7ApduPayloads decoded = factory.createCard(exchanges);

		assertArrayEquals(ByteArrayHexStringConverter.hexStringToByteArray("A1617602"), decoded.getGetDataOutput());
	}

	// exchanges which are not as a reader sends them: what cannot be made out is left out, and nothing is thrown

	@Test
	public void testNoExchanges() throws Exception {
		Mts7ApduPayloads decoded = factory.createCard(new Mts7ApduExchanges());

		assertEquals(new Mts7ApduPayloads(), decoded);
	}

	@Test
	public void testNull() throws Exception {
		Mts7ApduPayloads decoded = factory.createCard(null);

		assertEquals(new Mts7ApduPayloads(), decoded);
	}

	@Test
	public void testExchangeWithoutResponse() throws Exception {
		// the card did not respond to the last command
		Mts7ApduExchanges exchanges = new Mts7ApduExchanges();
		exchanges.add(SELECT_BOB_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("64009000"));
		exchanges.add(GET_NEXT_DATA_COMMAND, null);

		Mts7ApduPayloads decoded = factory.createCard(exchanges);

		assertArrayEquals(ByteArrayHexStringConverter.hexStringToByteArray("6400"), decoded.getSelectApplicationOutput());
		assertFalse(decoded.hasGetDataOutput());
	}

	@Test
	public void testExchangeWithoutCommand() throws Exception {
		Mts7ApduExchanges exchanges = new Mts7ApduExchanges();
		exchanges.add(null, ByteArrayHexStringConverter.hexStringToByteArray("64009000"));
		exchanges.add(GET_NEXT_DATA_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("A1617601" + "9000"));

		Mts7ApduPayloads decoded = factory.createCard(exchanges);

		assertFalse(decoded.hasSelectApplicationOutput());
		assertArrayEquals(ByteArrayHexStringConverter.hexStringToByteArray("A1617601"), decoded.getGetDataOutput());
	}

	@Test
	public void testCommandWhichIsShorterThanAHeader() throws Exception {
		Mts7ApduExchanges exchanges = new Mts7ApduExchanges();
		exchanges.add(ByteArrayHexStringConverter.hexStringToByteArray("00A4"), ByteArrayHexStringConverter.hexStringToByteArray("64009000"));
		exchanges.add(GET_NEXT_DATA_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("A1617601" + "9000"));

		Mts7ApduPayloads decoded = factory.createCard(exchanges);

		assertFalse(decoded.hasSelectApplicationOutput());
		assertArrayEquals(ByteArrayHexStringConverter.hexStringToByteArray("A1617601"), decoded.getGetDataOutput());
	}

	@Test
	public void testResponseWhichIsShorterThanAStatusWord() throws Exception {
		Mts7ApduExchanges exchanges = new Mts7ApduExchanges();
		exchanges.add(SELECT_BOB_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("90"));
		exchanges.add(GET_NEXT_DATA_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("A1617601" + "9000"));

		Mts7ApduPayloads decoded = factory.createCard(exchanges);

		assertFalse(decoded.hasSelectApplicationOutput());
		assertArrayEquals(ByteArrayHexStringConverter.hexStringToByteArray("A1617601"), decoded.getGetDataOutput());
	}

	@Test
	public void testMobileTicketBundleWithAPartWhichTheCardDidNotRespondWith() throws Exception {
		// the parts before and after the missing one are not one MTB
		Mts7ApduExchanges exchanges = new Mts7ApduExchanges();
		exchanges.add(SELECT_BOB_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("9000"));
		exchanges.add(GET_NEXT_DATA_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("A161" + "6102"));
		exchanges.add(GET_RESPONSE_COMMAND, null);
		exchanges.add(GET_RESPONSE_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("7601" + "9000"));

		Mts7ApduPayloads decoded = factory.createCard(exchanges);

		assertFalse(decoded.hasGetDataOutput());
	}

	@Test
	public void testMobileTicketBundleAfterOneWithAPartWhichTheCardDidNotRespondWith() throws Exception {
		// the first which the card returned all of
		Mts7ApduExchanges exchanges = new Mts7ApduExchanges();
		exchanges.add(SELECT_BOB_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("9000"));
		exchanges.add(GET_NEXT_DATA_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("A161" + "6102"));
		exchanges.add(GET_RESPONSE_COMMAND, null);
		exchanges.add(GET_RESPONSE_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("7601" + "9000"));
		exchanges.add(GET_NEXT_DATA_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("A1617602" + "9000"));

		Mts7ApduPayloads decoded = factory.createCard(exchanges);

		assertArrayEquals(ByteArrayHexStringConverter.hexStringToByteArray("A1617602"), decoded.getGetDataOutput());
	}

	@Test
	public void testPartOfAResponseWithoutTheCommandWhichItIsAResponseTo() throws Exception {
		// GET RESPONSE with the rest of a response which is not there
		Mts7ApduExchanges exchanges = new Mts7ApduExchanges();
		exchanges.add(SELECT_BOB_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("9000"));
		exchanges.add(GET_RESPONSE_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("7601" + "9000"));

		Mts7ApduPayloads decoded = factory.createCard(exchanges);

		assertFalse(decoded.hasGetDataOutput());
		assertArrayEquals(new byte[0], decoded.getSelectApplicationOutput());
	}

	@Test
	public void testInternalAuthenticateWhoseLengthsDoNotAddUp() throws Exception {
		// the command says that it has 32 bytes of challenge, and has four: the challenge is not known, so the signature says nothing
		Mts7ApduExchanges exchanges = new Mts7ApduExchanges();
		exchanges.add(SELECT_BOB_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("64009000"));
		exchanges.add(ByteArrayHexStringConverter.hexStringToByteArray("0088000020" + "01020304"),
				ByteArrayHexStringConverter.hexStringToByteArray("0102039000"));

		Mts7ApduPayloads decoded = factory.createCard(exchanges);

		assertArrayEquals(ByteArrayHexStringConverter.hexStringToByteArray("6400"), decoded.getSelectApplicationOutput());
		assertFalse(decoded.hasInternalAuthenticateOutput());
	}

}
