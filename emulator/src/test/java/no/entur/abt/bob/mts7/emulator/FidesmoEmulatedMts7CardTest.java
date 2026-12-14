package no.entur.abt.bob.mts7.emulator;

import static no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter.hexStringToByteArray;
import static no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter.toHexString;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Arrays;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The emulated card built {@linkplain EmulatedMts7Card.Builder#asFidesmoCard() as the card of Fidesmo}, with the commands which were sent to that card on a
 * reader, and what it answered: the status word and the number of bytes. The MTB of that card is 232 bytes, and so is the MTB here, so it fits in one
 * response, unless Le asks for less.
 */

public class FidesmoEmulatedMts7CardTest {

	private static final byte[] SUCCESS = { (byte) 0x90, 0x00 };
	private static final byte[] MORE = { 0x61, 0x00 };
	private static final byte[] WRONG_LENGTH = { 0x67, 0x00 };
	private static final byte[] REFERENCED_DATA_NOT_FOUND = { 0x6A, (byte) 0x88 };

	private static final byte[] SELECT = hexStringToByteArray("00A4040006A0000007810100");
	private static final byte[] GET_NEXT_DATA = hexStringToByteArray("00CC7F2100");
	private static final byte[] GET_NEXT_DATA_WITH_AN_LE_OF_SIXTEEN = hexStringToByteArray("00CC7F2110");
	private static final byte[] GET_RESPONSE = hexStringToByteArray("00C0000000");
	private static final String CHALLENGE = "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F";

	private EmulatedMts7Card card;
	private byte[] mtb;

	@BeforeEach
	public void createCard() throws Exception {
		// the participant, the key identifier, the serial and the signature counter of the card on the reader
		card = EmulatedMts7Card.newBuilder(EmulatedMts7CardIssuer.ec(36, "h2"))
				.withSerial(0x0114A55E1EBCL)
				.withSignatureCounter(0x1A)
				.asFidesmoCard()
				.build();
		mtb = card.getResources().getMobileTicketBundle();
	}

	// the certificate

	@Test
	public void testMobileTicketBundleIsAsLongAsOnTheReader() {
		assertThat(mtb).hasSize(232);
	}

	@Test
	public void testMobileTicketBundleIsEncodedAsOnTheReader() {
		// the MTB Container of definite length, with an Issuer Signed Ticket Bundle of indefinite length (9F), and a header which is a map of indefinite
		// length (BF), up to the major version of the issuer (miv), which is 6 on the card, and 1 here
		assertThat(toHexString(mtb)).startsWith("A26176426131617058DE9F5895BF63616C6765455332353663696964623336636B6964626832636D697661");
		// the token public key, a map of indefinite length
		assertThat(toHexString(mtb)).contains("6374706BBF636B74796245436363727665502D3235366178782B");
		// the end of the token public key and of the header (FF FF), the empty Ticket Bundle (BF FF), and the issuer signature, which ends the array (FF)
		assertThat(toHexString(Arrays.copyOfRange(mtb, mtb.length - 72, mtb.length - 65))).isEqualTo("FFFF42BFFF5840");
		assertThat(mtb[mtb.length - 1]).isEqualTo((byte) 0xFF);
	}

	// select application

	@Test
	public void testSelect() throws Exception {
		// the response of the card on the reader, to the byte
		byte[] response = card.transceive(SELECT);

		assertThat(response).isEqualTo(hexStringToByteArray("64296E274F10A00000078101010024000114A55E1EBC7A05930300001A7F660802020100020201008A0105" + "9000"));
	}

	@Test
	public void testSelectWithoutLe() throws Exception {
		byte[] response = card.transceive(hexStringToByteArray("00A4040006A00000078101"));

		assertThat(response).hasSize(43 + 2);
		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testSelectWithAnLeOfOne() throws Exception {
		byte[] response = card.transceive(hexStringToByteArray("00A4040006A0000007810101"));

		assertThat(response).hasSize(43 + 2);
		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testSelectInExtendedLength() throws Exception {
		// also before the application is selected
		byte[] response = card.transceive(hexStringToByteArray("00A40400000006A000000781010000"));

		assertThat(response).isEqualTo(WRONG_LENGTH);
	}

	@Test
	public void testSelectInExtendedLengthOfTheSelectedApplication() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00A40400000006A000000781010000"));

		assertThat(response).isEqualTo(WRONG_LENGTH);
	}

	// the application-related data

	@Test
	public void testGetApplicationRelatedData() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CA006E00"));

		assertThat(response).isEqualTo(hexStringToByteArray("6E274F10A00000078101010024000114A55E1EBC7A05930300001A7F660802020100020201008A0105" + "9000"));
	}

	@Test
	public void testGetApplicationRelatedDataWithAnLeOfSixteen() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CA006E10"));

		assertThat(response).hasSize(41 + 2);
		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testGetApplicationRelatedDataWithoutLe() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CA006E"));

		assertThat(response).hasSize(41 + 2);
		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testGetApplicationRelatedDataInExtendedLength() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CA006E000000"));

		assertThat(response).isEqualTo(WRONG_LENGTH);
	}

	// the MTB: all of it to an Le of 00, no more than Le, and 61 00 for the rest, whatever is left

	@Test
	public void testGetNextData() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(GET_NEXT_DATA);

		assertThat(response).hasSize(232 + 2);
		assertThat(response).startsWith(mtb);
		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testGetNextDataWithAnLeOfOne() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CC7F2101"));

		assertThat(response).isEqualTo(new byte[] { mtb[0], 0x61, 0x00 });
	}

	@Test
	public void testGetNextDataWithAnLeOfSixteen() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(GET_NEXT_DATA_WITH_AN_LE_OF_SIXTEEN);

		assertThat(response).hasSize(16 + 2);
		assertThat(response).startsWith(Arrays.copyOf(mtb, 16));
		assertThat(response).endsWith(MORE);
	}

	@Test
	public void testGetNextDataWithAnLeOf255() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CC7F21FF"));

		assertThat(response).hasSize(232 + 2);
		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testGetNextDataWithoutLe() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CC7F21"));

		assertThat(response).isEqualTo(MORE);
	}

	@Test
	public void testGetNextDataInExtendedLength() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CC7F21000000"));

		assertThat(response).isEqualTo(WRONG_LENGTH);
	}

	@Test
	public void testGetNextDataInExtendedLengthWithAnLeOfSixteen() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CC7F21000010"));

		assertThat(response).isEqualTo(WRONG_LENGTH);
	}

	@Test
	public void testGetNextDataAfterExtendedLengthIsRejected() throws Exception {
		// as the reader does: the card has not started to return its MTB
		card.transceive(SELECT);
		card.transceive(hexStringToByteArray("00CC7F21000000"));

		byte[] response = card.transceive(GET_NEXT_DATA);

		assertThat(response).hasSize(232 + 2);
		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testGetNextDataAfterTheMobileTicketBundle() throws Exception {
		card.transceive(SELECT);
		card.transceive(GET_NEXT_DATA);

		byte[] response = card.transceive(GET_NEXT_DATA);

		assertThat(response).isEqualTo(REFERENCED_DATA_NOT_FOUND);
	}

	@Test
	public void testGetNextDataAfterAPartOfTheMobileTicketBundle() throws Exception {
		card.transceive(SELECT);
		card.transceive(GET_NEXT_DATA_WITH_AN_LE_OF_SIXTEEN);

		byte[] response = card.transceive(GET_NEXT_DATA_WITH_AN_LE_OF_SIXTEEN);

		assertThat(response).isEqualTo(REFERENCED_DATA_NOT_FOUND);
	}

	@Test
	public void testGetDataOfTheMobileTicketBundleWithAnLeOfSixteen() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CA7F2110"));

		assertThat(response).hasSize(16 + 2);
		assertThat(response).endsWith(MORE);
	}

	@Test
	public void testGetDataOfTheMobileTicketBundleStartsOver() throws Exception {
		card.transceive(SELECT);
		card.transceive(GET_NEXT_DATA_WITH_AN_LE_OF_SIXTEEN);

		byte[] response = card.transceive(hexStringToByteArray("00CA7F2100"));

		assertThat(response).hasSize(232 + 2);
		assertThat(response).startsWith(mtb);
		assertThat(response).endsWith(SUCCESS);
	}

	// the rest of the MTB

	@Test
	public void testGetResponse() throws Exception {
		card.transceive(SELECT);
		card.transceive(GET_NEXT_DATA_WITH_AN_LE_OF_SIXTEEN);

		byte[] response = card.transceive(hexStringToByteArray("00C0000000"));

		assertThat(response).hasSize(216 + 2);
		assertThat(response).startsWith(Arrays.copyOfRange(mtb, 16, mtb.length));
		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testGetResponseInSmallerParts() throws Exception {
		// 61 00 after each part, whatever is left
		card.transceive(SELECT);
		card.transceive(GET_NEXT_DATA_WITH_AN_LE_OF_SIXTEEN);

		byte[] one = card.transceive(hexStringToByteArray("00C0000001"));
		byte[] sixteen = card.transceive(hexStringToByteArray("00C0000010"));
		byte[] rest = card.transceive(hexStringToByteArray("00C0000000"));

		assertThat(one).isEqualTo(new byte[] { mtb[16], 0x61, 0x00 });
		assertThat(sixteen).hasSize(16 + 2);
		assertThat(sixteen).startsWith(Arrays.copyOfRange(mtb, 17, 33));
		assertThat(sixteen).endsWith(MORE);
		assertThat(rest).hasSize(199 + 2);
		assertThat(rest).startsWith(Arrays.copyOfRange(mtb, 33, mtb.length));
		assertThat(rest).endsWith(SUCCESS);
	}

	@Test
	public void testGetResponseWithoutLe() throws Exception {
		card.transceive(SELECT);
		card.transceive(GET_NEXT_DATA_WITH_AN_LE_OF_SIXTEEN);

		byte[] response = card.transceive(hexStringToByteArray("00C00000"));

		assertThat(response).isEqualTo(MORE);
	}

	@Test
	public void testGetResponseAfterGetNextDataWithoutLe() throws Exception {
		card.transceive(SELECT);
		card.transceive(hexStringToByteArray("00CC7F21"));

		byte[] response = card.transceive(hexStringToByteArray("00C0000000"));

		assertThat(response).hasSize(232 + 2);
		assertThat(response).startsWith(mtb);
		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testGetResponseInExtendedLength() throws Exception {
		// rejected, and what is left is left
		card.transceive(SELECT);
		card.transceive(GET_NEXT_DATA_WITH_AN_LE_OF_SIXTEEN);

		byte[] extended = card.transceive(hexStringToByteArray("00C00000000000"));
		byte[] response = card.transceive(hexStringToByteArray("00C0000000"));

		assertThat(extended).isEqualTo(WRONG_LENGTH);
		assertThat(response).hasSize(216 + 2);
		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testGetResponseInExtendedLengthWithAnLeOfOne() throws Exception {
		card.transceive(SELECT);
		card.transceive(GET_NEXT_DATA_WITH_AN_LE_OF_SIXTEEN);

		byte[] response = card.transceive(hexStringToByteArray("00C00000000001"));

		assertThat(response).isEqualTo(WRONG_LENGTH);
	}

	// the signature: 64 bytes, of an EC key, whatever Le is

	@Test
	public void testInternalAuthenticate() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("0088000020" + CHALLENGE + "00"));

		assertThat(response).hasSize(64 + 2);
		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testInternalAuthenticateWithAnLeOfSixteen() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("0088000020" + CHALLENGE + "10"));

		assertThat(response).hasSize(64 + 2);
		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testInternalAuthenticateWithoutLe() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("0088000020" + CHALLENGE));

		assertThat(response).hasSize(64 + 2);
		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testInternalAuthenticateInExtendedLength() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00880000000020" + CHALLENGE + "0000"));

		assertThat(response).isEqualTo(WRONG_LENGTH);
	}

	@Test
	public void testInternalAuthenticateWithAShorterChallenge() throws Exception {
		// rejected, and nothing is signed
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("008800001F" + CHALLENGE.substring(0, 62) + "00"));
		byte[] data = card.transceive(hexStringToByteArray("00CA006E00"));

		assertThat(response).isEqualTo(WRONG_LENGTH);
		assertThat(data).isEqualTo(hexStringToByteArray("6E274F10A00000078101010024000114A55E1EBC7A05930300001A7F660802020100020201008A0105" + "9000"));
	}

	@Test
	public void testSignatureCounterAfterASignature() throws Exception {
		// one more for each signature, as on the reader: 00001A, then 00001B
		card.transceive(SELECT);
		card.transceive(hexStringToByteArray("0088000020" + CHALLENGE + "00"));

		byte[] response = card.transceive(hexStringToByteArray("00CA006E00"));

		assertThat(response).isEqualTo(hexStringToByteArray("6E274F10A00000078101010024000114A55E1EBC7A05930300001B7F660802020100020201008A0105" + "9000"));
	}

	// what the card on the reader did not show: an MTB which does not fit in one response

	@Test
	public void testGetNextDataOfALongerMobileTicketBundle() throws Exception {
		// 254 bytes and 61 00, so that the response is within the 256 bytes which the card says
		EmulatedMts7Card longer = EmulatedMts7Card.newBuilder(EmulatedMts7CardIssuer.ec(36, "h2"))
				.withNotBefore("20230616T110236Z")
				.withExpires("20301231T235959Z")
				.asFidesmoCard()
				.build();
		byte[] longerMtb = longer.getResources().getMobileTicketBundle();
		longer.transceive(SELECT);

		byte[] response = longer.transceive(GET_NEXT_DATA);

		assertThat(longerMtb).hasSize(275);
		assertThat(response).hasSize(254 + 2);
		assertThat(response).startsWith(Arrays.copyOf(longerMtb, 254));
		assertThat(response).endsWith(MORE);
	}

	@Test
	public void testGetResponseOfALongerMobileTicketBundle() throws Exception {
		EmulatedMts7Card longer = EmulatedMts7Card.newBuilder(EmulatedMts7CardIssuer.ec(36, "h2"))
				.withNotBefore("20230616T110236Z")
				.withExpires("20301231T235959Z")
				.asFidesmoCard()
				.build();
		byte[] longerMtb = longer.getResources().getMobileTicketBundle();
		longer.transceive(SELECT);
		longer.transceive(GET_NEXT_DATA);

		byte[] response = longer.transceive(GET_RESPONSE);

		assertThat(response).hasSize(21 + 2);
		assertThat(response).startsWith(Arrays.copyOfRange(longerMtb, 254, 275));
		assertThat(response).endsWith(SUCCESS);
	}

	// the MTB in parts, which the card on the reader did not return: 61 00 after each part too

	@Test
	public void testGetNextDataInParts() throws Exception {
		// 50, 50, 50, 50 and 32 bytes
		EmulatedMts7Card inParts = EmulatedMts7Card.newBuilder(EmulatedMts7CardIssuer.ec(36, "h2"))
				.asFidesmoCard()
				.withGetMobileTicketBundle(bundle -> bundle.inParts(50))
				.build();
		inParts.transceive(SELECT);

		byte[] first = inParts.transceive(GET_NEXT_DATA);
		byte[] second = inParts.transceive(GET_RESPONSE);
		byte[] third = inParts.transceive(GET_RESPONSE);
		byte[] fourth = inParts.transceive(GET_RESPONSE);
		byte[] last = inParts.transceive(GET_RESPONSE);

		assertThat(first).hasSize(50 + 2);
		assertThat(first).endsWith(MORE);
		assertThat(second).hasSize(50 + 2);
		assertThat(second).endsWith(MORE);
		assertThat(third).hasSize(50 + 2);
		assertThat(third).endsWith(MORE);
		assertThat(fourth).hasSize(50 + 2);
		assertThat(fourth).endsWith(MORE);
		assertThat(last).hasSize(32 + 2);
		assertThat(last).endsWith(SUCCESS);
	}

	@Test
	public void testGetNextDataInPartsLostInTheMiddle() throws Exception {
		// lost at the second GET RESPONSE
		EmulatedMts7Card lost = EmulatedMts7Card.newBuilder(EmulatedMts7CardIssuer.ec(36, "h2"))
				.asFidesmoCard()
				.withGetMobileTicketBundle(bundle -> bundle.lostInTheMiddle(2).inParts(50))
				.build();
		lost.transceive(SELECT);

		byte[] first = lost.transceive(GET_NEXT_DATA);
		byte[] second = lost.transceive(GET_RESPONSE);

		assertThat(first).hasSize(50 + 2);
		assertThat(first).endsWith(MORE);
		assertThat(second).hasSize(50 + 2);
		assertThat(second).endsWith(MORE);
		assertThatThrownBy(() -> lost.transceive(GET_RESPONSE)).hasMessageContaining(EmulatedMts7Card.LOST_MESSAGE);
	}

}
