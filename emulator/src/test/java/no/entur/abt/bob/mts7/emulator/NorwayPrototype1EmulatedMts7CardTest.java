package no.entur.abt.bob.mts7.emulator;

import static no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter.hexStringToByteArray;
import static no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter.toHexString;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The emulated card built {@linkplain EmulatedMts7Card.Builder#asNorwayPrototype1Card() as the Norway prototype 1 card}, with the commands which were sent to
 * that card on a reader, and what it answered: the status word and the number of bytes. The MTB of the card on the reader is 242 bytes, and so is the MTB
 * here, so it comes in one response. The card was issued first with a not-before date (nbf), which made its MTB 259 bytes, 3 more than a response holds: it
 * came in two responses, 256 bytes and 3, which is what {@linkplain #newLongCard()} is for.
 */

public class NorwayPrototype1EmulatedMts7CardTest {

	private static final byte[] SUCCESS = { (byte) 0x90, 0x00 };
	private static final byte[] WRONG_LENGTH = { 0x67, 0x00 };
	private static final byte[] REFERENCED_DATA_NOT_FOUND = { 0x6A, (byte) 0x88 };

	private static final byte[] SELECT = hexStringToByteArray("00A4040006A0000007810100");
	private static final byte[] GET_NEXT_DATA = hexStringToByteArray("00CC7F2100");
	private static final byte[] GET_NEXT_DATA_WITH_AN_LE_OF_SIXTEEN = hexStringToByteArray("00CC7F2110");
	private static final byte[] GET_RESPONSE = hexStringToByteArray("00C0000000");
	private static final String CHALLENGE = "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F";

	// the application-related data of the card on the reader, to the byte: the lifecycle status (8A) right after the application identifier
	private static final String APPLICATION_RELATED_DATA = "6E274F10A0000007810101004700F165B70E6CB38A01007A0593030000017F66080202010002020100";

	private EmulatedMts7Card card;
	private byte[] mtb;

	private EmulatedMts7Card longCard;
	private byte[] longMtb;

	@BeforeEach
	public void createCards() throws Exception {
		card = newCard().build();
		mtb = card.getResources().getMobileTicketBundle();

		longCard = newLongCard().build();
		longMtb = longCard.getResources().getMobileTicketBundle();
	}

	/**
	 * @return the card on the reader: the participant, the key identifier, the serial and the signature counter of the card when it was first read, which
	 *         has no not-before date
	 */

	private static EmulatedMts7Card.Builder newCard() {
		return EmulatedMts7Card.newBuilder(EmulatedMts7CardIssuer.ec(71, "mtb-prd-20261125"))
				.withSerial(0xF165B70E6CB3L)
				.withSignatureCounter(1)
				.asNorwayPrototype1Card();
	}

	/**
	 * @return the card as it was issued first: another key identifier and serial, and a not-before date, which made its MTB 259 bytes
	 */

	private static EmulatedMts7Card.Builder newLongCard() {
		return EmulatedMts7Card.newBuilder(EmulatedMts7CardIssuer.ec(71, "prd-20261104"))
				.withNotBefore("20261215T121555Z")
				.withSerial(0x0AC8BE22EF32L)
				.withSignatureCounter(1)
				.asNorwayPrototype1Card();
	}

	private static byte[] withStatus(byte[] data, byte[] status) {
		byte[] response = Arrays.copyOf(data, data.length + status.length);
		System.arraycopy(status, 0, response, data.length, status.length);
		return response;
	}

	// the certificate

	@Test
	public void testMobileTicketBundleIsAsLongAsOnTheReader() {
		assertThat(mtb).hasSize(242);
	}

	@Test
	public void testMobileTicketBundleIsEncodedAsOnTheReader() {
		// the MTB Container, an Issuer Signed Ticket Bundle of three elements, and a header which is a map of five entries, all of definite length, up to the
		// major version of the issuer (miv), which is 6 on the card, and 1 here
		assertThat(toHexString(mtb)).startsWith(
				"A26176426131617058E88358A1A563616C6765455332353663696964623731636B6964706D74622D7072642D3230323631313235636D69766131");
		// the token public key follows the major version: there is no not-before date (nbf) and no expiry (exp)
		assertThat(toHexString(mtb)).contains("636D697661316374706BA4636B74796245436363727665502D3235366178782B");
		// the empty Ticket Bundle (41 A0), and the issuer signature of 64 bytes, which ends the array
		assertThat(toHexString(Arrays.copyOfRange(mtb, mtb.length - 68, mtb.length - 64))).isEqualTo("41A05840");
	}

	@Test
	public void testMobileTicketBundleWithANotBeforeDateIsAsLongAsBefore() {
		// the card as it was issued first: its key identifier is 4 characters shorter, and the not-before date (21 bytes) makes the MTB 259 bytes
		assertThat(longMtb).hasSize(259);
		assertThat(toHexString(longMtb)).startsWith(
				"A26176426131617058F98358B2A663616C6765455332353663696964623731636B69646C7072642D3230323631313034636D69766131");
		assertThat(toHexString(longMtb)).contains("636E6266703230323631323135543132313535355A6374706BA4");
	}

	@Test
	public void testNotBeforeDateMakesTheMobileTicketBundleTooLongForOneResponse() throws Exception {
		// 21 bytes of the date: 263 bytes, which is 7 more than a response holds
		EmulatedMts7Card withNotBefore = newCard().withNotBefore("20261216T091500Z").build();
		byte[] notBeforeMtb = withNotBefore.getResources().getMobileTicketBundle();
		withNotBefore.transceive(SELECT);

		byte[] first = withNotBefore.transceive(GET_NEXT_DATA);
		byte[] second = withNotBefore.transceive(GET_RESPONSE);

		assertThat(notBeforeMtb).hasSize(263);
		assertThat(first).isEqualTo(withStatus(Arrays.copyOf(notBeforeMtb, 256), new byte[] { 0x61, 0x07 }));
		assertThat(second).isEqualTo(withStatus(Arrays.copyOfRange(notBeforeMtb, 256, 263), SUCCESS));
	}

	// select application

	@Test
	public void testSelect() throws Exception {
		// the response of the card on the reader, to the byte
		byte[] response = card.transceive(SELECT);

		assertThat(response).isEqualTo(hexStringToByteArray("6429" + APPLICATION_RELATED_DATA + "9000"));
	}

	@Test
	public void testSelectWithoutLe() throws Exception {
		// whole, whatever Le is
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
		// what was selected still is
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00A40400000006A000000781010000"));
		byte[] data = card.transceive(hexStringToByteArray("00CA006E00"));

		assertThat(response).isEqualTo(WRONG_LENGTH);
		assertThat(data).isEqualTo(hexStringToByteArray(APPLICATION_RELATED_DATA + "9000"));
	}

	// the application-related data: the lifecycle status first, and 256 and 256

	@Test
	public void testGetApplicationRelatedData() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CA006E00"));

		assertThat(response).isEqualTo(hexStringToByteArray(APPLICATION_RELATED_DATA + "9000"));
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

	// the MTB of the card on the reader: 242 bytes, which fit in one response. No more than Le, 61xx with how much is left, and as much as to an Le of
	// 00 without Le

	@Test
	public void testGetNextData() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(GET_NEXT_DATA);

		assertThat(response).isEqualTo(withStatus(mtb, SUCCESS));
	}

	@Test
	public void testGetNextDataWithAnLeOfOne() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CC7F2101"));

		assertThat(response).isEqualTo(new byte[] { mtb[0], 0x61, (byte) 0xF1 });
	}

	@Test
	public void testGetNextDataWithAnLeOfSixteen() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(GET_NEXT_DATA_WITH_AN_LE_OF_SIXTEEN);

		assertThat(response).isEqualTo(withStatus(Arrays.copyOf(mtb, 16), new byte[] { 0x61, (byte) 0xE2 }));
	}

	@Test
	public void testGetNextDataWithAnLeOf128() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CC7F2180"));

		assertThat(response).isEqualTo(withStatus(Arrays.copyOf(mtb, 128), new byte[] { 0x61, 0x72 }));
	}

	@Test
	public void testGetNextDataWithAnLeOfAllButOne() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CC7F21F1"));

		assertThat(response).isEqualTo(withStatus(Arrays.copyOf(mtb, 241), new byte[] { 0x61, 0x01 }));
	}

	@Test
	public void testGetNextDataWithAnLeOfAll() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CC7F21F2"));

		assertThat(response).isEqualTo(withStatus(mtb, SUCCESS));
	}

	@Test
	public void testGetNextDataWithAnLeOf255() throws Exception {
		// more than there is
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CC7F21FF"));

		assertThat(response).isEqualTo(withStatus(mtb, SUCCESS));
	}

	@Test
	public void testGetNextDataWithoutLe() throws Exception {
		// as to an Le of 00, which is not what the default card does
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CC7F21"));

		assertThat(response).isEqualTo(withStatus(mtb, SUCCESS));
	}

	@Test
	public void testGetNextDataAfterExtendedLengthIsRejected() throws Exception {
		// as the reader does: the card has not started to return its MTB
		card.transceive(SELECT);
		card.transceive(hexStringToByteArray("00CC7F21000000"));

		byte[] response = card.transceive(GET_NEXT_DATA);

		assertThat(response).isEqualTo(withStatus(mtb, SUCCESS));
	}

	@Test
	public void testGetNextDataAfterTheMobileTicketBundle() throws Exception {
		card.transceive(SELECT);
		card.transceive(GET_NEXT_DATA);

		byte[] response = card.transceive(GET_NEXT_DATA);

		assertThat(response).isEqualTo(REFERENCED_DATA_NOT_FOUND);
	}

	@Test
	public void testGetNextDataAfterTheApplicationRelatedData() throws Exception {
		// the MTB which was returned is not started over by GET DATA of anything else
		card.transceive(SELECT);
		card.transceive(GET_NEXT_DATA);
		card.transceive(hexStringToByteArray("00CA006E00"));

		byte[] response = card.transceive(GET_NEXT_DATA);

		assertThat(response).isEqualTo(REFERENCED_DATA_NOT_FOUND);
	}

	@Test
	public void testGetNextDataAfterSelectStartsOver() throws Exception {
		card.transceive(SELECT);
		card.transceive(GET_NEXT_DATA_WITH_AN_LE_OF_SIXTEEN);
		card.transceive(SELECT);

		byte[] response = card.transceive(GET_NEXT_DATA);

		assertThat(response).isEqualTo(withStatus(mtb, SUCCESS));
	}

	@Test
	public void testGetDataOfTheMobileTicketBundleWithAnLeOfSixteen() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CA7F2110"));

		assertThat(response).isEqualTo(withStatus(Arrays.copyOf(mtb, 16), new byte[] { 0x61, (byte) 0xE2 }));
	}

	@Test
	public void testGetDataOfTheMobileTicketBundleStartsOver() throws Exception {
		card.transceive(SELECT);
		card.transceive(hexStringToByteArray("00CA7F2110"));

		byte[] response = card.transceive(hexStringToByteArray("00CA7F2100"));

		assertThat(response).isEqualTo(withStatus(mtb, SUCCESS));
	}

	// the rest of the MTB

	@Test
	public void testGetResponseAfterAPartOfTheMobileTicketBundle() throws Exception {
		card.transceive(SELECT);
		card.transceive(GET_NEXT_DATA_WITH_AN_LE_OF_SIXTEEN);

		byte[] response = card.transceive(GET_RESPONSE);

		assertThat(response).isEqualTo(withStatus(Arrays.copyOfRange(mtb, 16, mtb.length), SUCCESS));
	}

	@Test
	public void testGetResponseAfterAnLeOfOne() throws Exception {
		card.transceive(SELECT);
		card.transceive(hexStringToByteArray("00CC7F2101"));

		byte[] response = card.transceive(GET_RESPONSE);

		assertThat(response).isEqualTo(withStatus(Arrays.copyOfRange(mtb, 1, mtb.length), SUCCESS));
	}

	@Test
	public void testGetResponseInSmallerParts() throws Exception {
		// 61xx after each part with how much is left, until it is all
		card.transceive(SELECT);
		card.transceive(GET_NEXT_DATA_WITH_AN_LE_OF_SIXTEEN);

		byte[] first = card.transceive(hexStringToByteArray("00C0000020"));
		byte[] second = card.transceive(hexStringToByteArray("00C0000020"));
		byte[] rest = card.transceive(GET_RESPONSE);

		assertThat(first).isEqualTo(withStatus(Arrays.copyOfRange(mtb, 16, 48), new byte[] { 0x61, (byte) 0xC2 }));
		assertThat(second).isEqualTo(withStatus(Arrays.copyOfRange(mtb, 48, 80), new byte[] { 0x61, (byte) 0xA2 }));
		assertThat(rest).isEqualTo(withStatus(Arrays.copyOfRange(mtb, 80, mtb.length), SUCCESS));
	}

	@Test
	public void testGetResponseWithAnLeOfMoreThanIsLeft() throws Exception {
		// 1 byte is left, and 16 are asked for: the 1 and 9000
		card.transceive(SELECT);
		card.transceive(hexStringToByteArray("00CC7F21F1"));

		byte[] response = card.transceive(hexStringToByteArray("00C0000010"));

		assertThat(response).isEqualTo(withStatus(Arrays.copyOfRange(mtb, 241, mtb.length), SUCCESS));
	}

	@Test
	public void testGetResponseWithoutLe() throws Exception {
		// as to an Le of 00: all of what is left
		card.transceive(SELECT);
		card.transceive(GET_NEXT_DATA_WITH_AN_LE_OF_SIXTEEN);

		byte[] response = card.transceive(hexStringToByteArray("00C00000"));

		assertThat(response).isEqualTo(withStatus(Arrays.copyOfRange(mtb, 16, mtb.length), SUCCESS));
	}

	@Test
	public void testGetResponseInExtendedLength() throws Exception {
		// rejected, and what is left is left
		card.transceive(SELECT);
		card.transceive(GET_NEXT_DATA_WITH_AN_LE_OF_SIXTEEN);

		byte[] extended = card.transceive(hexStringToByteArray("00C00000000000"));
		byte[] response = card.transceive(GET_RESPONSE);

		assertThat(extended).isEqualTo(WRONG_LENGTH);
		assertThat(response).isEqualTo(withStatus(Arrays.copyOfRange(mtb, 16, mtb.length), SUCCESS));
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
	public void testGetNextDataAfterAPartOfTheMobileTicketBundle() throws Exception {
		card.transceive(SELECT);
		card.transceive(GET_NEXT_DATA_WITH_AN_LE_OF_SIXTEEN);

		byte[] response = card.transceive(GET_NEXT_DATA_WITH_AN_LE_OF_SIXTEEN);

		assertThat(response).isEqualTo(REFERENCED_DATA_NOT_FOUND);
	}

	@Test
	public void testGetResponseInExtendedLengthWithAnLeOfOne() throws Exception {
		card.transceive(SELECT);
		card.transceive(GET_NEXT_DATA_WITH_AN_LE_OF_SIXTEEN);

		byte[] response = card.transceive(hexStringToByteArray("00C00000000001"));

		assertThat(response).isEqualTo(WRONG_LENGTH);
	}

	// an MTB of 259 bytes, which does not fit in one response, as the MTB of the card as it was issued first, with a not-before date (21 bytes): 256
	// bytes and 61 03, and the 3 which are left to GET RESPONSE. Le and 61xx are as for the card on the reader, and as 61xx can say no more than FF bytes
	// are left, an Le of one is answered with 61FF.

	@Test
	public void testLongGetNextData() throws Exception {
		longCard.transceive(SELECT);

		byte[] response = longCard.transceive(GET_NEXT_DATA);

		assertThat(response).hasSize(256 + 2);
		assertThat(response).startsWith(Arrays.copyOf(longMtb, 256));
		assertThat(response).endsWith(new byte[] { 0x61, 0x03 });
	}

	@Test
	public void testLongGetNextDataWithAnLeOfOne() throws Exception {
		// 259 bytes are left, which is more than FF
		longCard.transceive(SELECT);

		byte[] response = longCard.transceive(hexStringToByteArray("00CC7F2101"));

		assertThat(response).isEqualTo(new byte[] { longMtb[0], 0x61, (byte) 0xFF });
	}

	@Test
	public void testLongGetNextDataWithAnLeOfSixteen() throws Exception {
		// 243 bytes are left
		longCard.transceive(SELECT);

		byte[] response = longCard.transceive(GET_NEXT_DATA_WITH_AN_LE_OF_SIXTEEN);

		assertThat(response).hasSize(16 + 2);
		assertThat(response).startsWith(Arrays.copyOf(longMtb, 16));
		assertThat(response).endsWith(new byte[] { 0x61, (byte) 0xF3 });
	}

	@Test
	public void testLongGetNextDataWithAnLeOf128() throws Exception {
		longCard.transceive(SELECT);

		byte[] response = longCard.transceive(hexStringToByteArray("00CC7F2180"));

		assertThat(response).hasSize(128 + 2);
		assertThat(response).endsWith(new byte[] { 0x61, (byte) 0x83 });
	}

	@Test
	public void testLongGetNextDataWithAnLeOf255() throws Exception {
		// 4 bytes are left
		longCard.transceive(SELECT);

		byte[] response = longCard.transceive(hexStringToByteArray("00CC7F21FF"));

		assertThat(response).hasSize(255 + 2);
		assertThat(response).startsWith(Arrays.copyOf(longMtb, 255));
		assertThat(response).endsWith(new byte[] { 0x61, 0x04 });
	}

	@Test
	public void testLongGetNextDataWithoutLe() throws Exception {
		// as to an Le of 00, which is not what the default card does
		longCard.transceive(SELECT);

		byte[] response = longCard.transceive(hexStringToByteArray("00CC7F21"));

		assertThat(response).hasSize(256 + 2);
		assertThat(response).startsWith(Arrays.copyOf(longMtb, 256));
		assertThat(response).endsWith(new byte[] { 0x61, 0x03 });
	}

	@Test
	public void testLongGetDataOfTheMobileTicketBundleWithAnLeOfSixteen() throws Exception {
		longCard.transceive(SELECT);

		byte[] response = longCard.transceive(hexStringToByteArray("00CA7F2110"));

		assertThat(response).hasSize(16 + 2);
		assertThat(response).endsWith(new byte[] { 0x61, (byte) 0xF3 });
	}

	@Test
	public void testLongGetDataOfTheMobileTicketBundleStartsOver() throws Exception {
		longCard.transceive(SELECT);
		longCard.transceive(hexStringToByteArray("00CA7F2110"));

		byte[] response = longCard.transceive(hexStringToByteArray("00CA7F2100"));

		assertThat(response).hasSize(256 + 2);
		assertThat(response).startsWith(Arrays.copyOf(longMtb, 256));
		assertThat(response).endsWith(new byte[] { 0x61, 0x03 });
	}

	// the rest of the MTB

	@Test
	public void testLongGetResponse() throws Exception {
		longCard.transceive(SELECT);
		longCard.transceive(GET_NEXT_DATA);

		byte[] response = longCard.transceive(GET_RESPONSE);

		assertThat(response).hasSize(3 + 2);
		assertThat(response).startsWith(Arrays.copyOfRange(longMtb, 256, longMtb.length));
		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testLongGetResponseAfterAPartOfTheMobileTicketBundle() throws Exception {
		longCard.transceive(SELECT);
		longCard.transceive(GET_NEXT_DATA_WITH_AN_LE_OF_SIXTEEN);

		byte[] response = longCard.transceive(GET_RESPONSE);

		assertThat(response).hasSize(243 + 2);
		assertThat(response).startsWith(Arrays.copyOfRange(longMtb, 16, longMtb.length));
		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testLongGetResponseAfterAnLeOfOne() throws Exception {
		// 256 bytes, which is as much as an Le of 00 asks for, and 2 which are left
		longCard.transceive(SELECT);
		longCard.transceive(hexStringToByteArray("00CC7F2101"));

		byte[] response = longCard.transceive(GET_RESPONSE);

		assertThat(response).hasSize(256 + 2);
		assertThat(response).startsWith(Arrays.copyOfRange(longMtb, 1, 257));
		assertThat(response).endsWith(new byte[] { 0x61, 0x02 });
	}

	@Test
	public void testLongGetResponseInSmallerParts() throws Exception {
		// 61xx after each part with how much is left, until it is all
		longCard.transceive(SELECT);
		longCard.transceive(GET_NEXT_DATA_WITH_AN_LE_OF_SIXTEEN);

		byte[] one = longCard.transceive(hexStringToByteArray("00C0000001"));
		byte[] sixteen = longCard.transceive(hexStringToByteArray("00C0000010"));
		byte[] oneHundredAndTwentyEight = longCard.transceive(hexStringToByteArray("00C0000080"));
		byte[] rest = longCard.transceive(GET_RESPONSE);

		assertThat(one).isEqualTo(new byte[] { longMtb[16], 0x61, (byte) 0xF2 });
		assertThat(sixteen).hasSize(16 + 2);
		assertThat(sixteen).startsWith(Arrays.copyOfRange(longMtb, 17, 33));
		assertThat(sixteen).endsWith(new byte[] { 0x61, (byte) 0xE2 });
		assertThat(oneHundredAndTwentyEight).hasSize(128 + 2);
		assertThat(oneHundredAndTwentyEight).startsWith(Arrays.copyOfRange(longMtb, 33, 161));
		assertThat(oneHundredAndTwentyEight).endsWith(new byte[] { 0x61, 0x62 });
		assertThat(rest).hasSize(98 + 2);
		assertThat(rest).startsWith(Arrays.copyOfRange(longMtb, 161, longMtb.length));
		assertThat(rest).endsWith(SUCCESS);
	}

	@Test
	public void testLongGetResponseWithAnLeOfMoreThanIsLeft() throws Exception {
		// 4 bytes are left, and 16 are asked for: the 4 and 9000
		longCard.transceive(SELECT);
		longCard.transceive(hexStringToByteArray("00CC7F21FF"));

		byte[] response = longCard.transceive(hexStringToByteArray("00C0000010"));

		assertThat(response).hasSize(4 + 2);
		assertThat(response).startsWith(Arrays.copyOfRange(longMtb, 255, longMtb.length));
		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testLongGetResponseWithAnLeOfWhatIsLeft() throws Exception {
		longCard.transceive(SELECT);
		longCard.transceive(hexStringToByteArray("00CC7F21FF"));

		byte[] three = longCard.transceive(hexStringToByteArray("00C0000003"));
		byte[] rest = longCard.transceive(hexStringToByteArray("00C0000002"));

		assertThat(three).hasSize(3 + 2);
		assertThat(three).endsWith(new byte[] { 0x61, 0x01 });
		assertThat(rest).hasSize(1 + 2);
		assertThat(rest).endsWith(SUCCESS);
	}

	@Test
	public void testLongGetResponseWithoutLe() throws Exception {
		// as to an Le of 00: all of what is left, which is less than 256
		longCard.transceive(SELECT);
		longCard.transceive(GET_NEXT_DATA_WITH_AN_LE_OF_SIXTEEN);

		byte[] response = longCard.transceive(hexStringToByteArray("00C00000"));

		assertThat(response).hasSize(243 + 2);
		assertThat(response).startsWith(Arrays.copyOfRange(longMtb, 16, longMtb.length));
		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testLongGetResponseInExtendedLength() throws Exception {
		// rejected, and what is left is left
		longCard.transceive(SELECT);
		longCard.transceive(GET_NEXT_DATA_WITH_AN_LE_OF_SIXTEEN);

		byte[] extended = longCard.transceive(hexStringToByteArray("00C00000000000"));
		byte[] response = longCard.transceive(GET_RESPONSE);

		assertThat(extended).isEqualTo(WRONG_LENGTH);
		assertThat(response).hasSize(243 + 2);
		assertThat(response).endsWith(SUCCESS);
	}

	// the signature: 64 bytes, of an EC key

	@Test
	public void testInternalAuthenticate() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("0088000020" + CHALLENGE + "00"));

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
	public void testInternalAuthenticateWithAnLeOfSixtyFour() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("0088000020" + CHALLENGE + "40"));

		assertThat(response).hasSize(64 + 2);
		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testInternalAuthenticateInExtendedLength() throws Exception {
		// rejected before it gets to the application: the signature is not counted
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00880000000020" + CHALLENGE + "0000"));
		byte[] data = card.transceive(hexStringToByteArray("00CA006E00"));

		assertThat(response).isEqualTo(WRONG_LENGTH);
		assertThat(data).isEqualTo(hexStringToByteArray(APPLICATION_RELATED_DATA + "9000"));
	}

	@Test
	public void testSignatureCounterAfterASignature() throws Exception {
		// one more for each signature, as on the reader: 000001, then 000002
		card.transceive(SELECT);
		card.transceive(hexStringToByteArray("0088000020" + CHALLENGE + "00"));

		byte[] response = card.transceive(hexStringToByteArray("00CA006E00"));

		assertThat(response).isEqualTo(hexStringToByteArray(APPLICATION_RELATED_DATA.replace("7A059303000001", "7A059303000002") + "9000"));
	}

	// what the card on the reader did not show: an MTB which does not fit in two responses, and parts of the MTB

	@Test
	public void testGetNextDataOfALongerMobileTicketBundle() throws Exception {
		// an expiry date makes the MTB of 259 bytes 22 bytes longer (the length of the Issuer Signed Ticket Bundle needs one more byte): 256 bytes, and 25 which are left
		EmulatedMts7Card longer = newLongCard().withExpires("20301231T235959Z").build();
		byte[] longerMtb = longer.getResources().getMobileTicketBundle();
		longer.transceive(SELECT);

		byte[] first = longer.transceive(GET_NEXT_DATA);
		byte[] second = longer.transceive(GET_RESPONSE);

		assertThat(longerMtb).hasSize(281);
		assertThat(first).hasSize(256 + 2);
		assertThat(first).startsWith(Arrays.copyOf(longerMtb, 256));
		assertThat(first).endsWith(new byte[] { 0x61, 0x19 });
		assertThat(second).hasSize(25 + 2);
		assertThat(second).startsWith(Arrays.copyOfRange(longerMtb, 256, 281));
		assertThat(second).endsWith(SUCCESS);
	}

	@Test
	public void testGetNextDataInParts() throws Exception {
		// parts of 50 bytes, with how much is left of the response which is returned in parts (206 of the 256), and then the rest of the MTB
		EmulatedMts7Card inParts = newLongCard().withGetMobileTicketBundle(bundle -> bundle.inParts(50)).build();
		inParts.transceive(SELECT);

		byte[] first = inParts.transceive(GET_NEXT_DATA);
		byte[] second = inParts.transceive(GET_RESPONSE);

		assertThat(first).hasSize(50 + 2);
		assertThat(first).endsWith(new byte[] { 0x61, (byte) 0xCE });
		assertThat(second).hasSize(50 + 2);
		assertThat(second).endsWith(new byte[] { 0x61, (byte) 0x9C });
	}

	@Test
	public void testGetNextDataInPartsIsAllOfTheMobileTicketBundle() throws Exception {
		EmulatedMts7Card inParts = newCard().withGetMobileTicketBundle(bundle -> bundle.inParts(50)).build();
		inParts.transceive(SELECT);

		ByteArrayOutputStream all = new ByteArrayOutputStream();
		byte[] response = inParts.transceive(GET_NEXT_DATA);
		all.write(response, 0, response.length - 2);
		while (StatusWords.isMore(response)) {
			response = inParts.transceive(GET_RESPONSE);
			all.write(response, 0, response.length - 2);
		}

		assertThat(response).endsWith(SUCCESS);
		assertThat(all.toByteArray()).isEqualTo(inParts.getResources().getMobileTicketBundle());
	}

	@Test
	public void testGetResponseWithoutLeAfterAPartOfTheMobileTicketBundle() throws Exception {
		// a part of 50 bytes, as to an Le of 00
		EmulatedMts7Card inParts = newLongCard().withGetMobileTicketBundle(bundle -> bundle.inParts(50)).build();
		inParts.transceive(SELECT);
		inParts.transceive(GET_NEXT_DATA);

		byte[] response = inParts.transceive(hexStringToByteArray("00C00000"));

		assertThat(response).hasSize(50 + 2);
		assertThat(response).startsWith(Arrays.copyOfRange(inParts.getResources().getMobileTicketBundle(), 50, 100));
	}

	@Test
	public void testSelectInPartsAnswersAGetResponseWithoutLeAsAnLeOfZero() throws Exception {
		// a part of 16 bytes, not none: the other responses which come in parts have the Le which is assumed too
		EmulatedMts7Card inParts = newCard().withSelectApplication(select -> select.inParts(16)).build();

		byte[] whole = card.transceive(SELECT);
		byte[] first = inParts.transceive(SELECT);
		byte[] second = inParts.transceive(hexStringToByteArray("00C00000"));

		// 43 bytes of data: 27 are left after the first part, and 11 after the second
		assertThat(first).isEqualTo(withStatus(Arrays.copyOf(whole, 16), new byte[] { 0x61, 0x1B }));
		assertThat(second).isEqualTo(withStatus(Arrays.copyOfRange(whole, 16, 32), new byte[] { 0x61, 0x0B }));
	}

	@Test
	public void testGetApplicationRelatedDataInPartsAnswersAGetResponseWithoutLeAsAnLeOfZero() throws Exception {
		EmulatedMts7Card inParts = newCard().withGetApplicationRelatedData(data -> data.inParts(16)).build();
		inParts.transceive(SELECT);

		byte[] first = inParts.transceive(hexStringToByteArray("00CA006E00"));
		byte[] second = inParts.transceive(hexStringToByteArray("00C00000"));

		assertThat(first).hasSize(16 + 2);
		assertThat(second).hasSize(16 + 2);
		assertThat(second).isNotEqualTo(first);
	}

	@Test
	public void testInternalAuthenticateInPartsAnswersAGetResponseWithoutLeAsAnLeOfZero() throws Exception {
		EmulatedMts7Card inParts = newCard().withInternalAuthenticate(authenticate -> authenticate.inParts(16)).build();
		inParts.transceive(SELECT);

		byte[] first = inParts.transceive(hexStringToByteArray("0088000020" + CHALLENGE + "00"));
		byte[] second = inParts.transceive(hexStringToByteArray("00C00000"));

		assertThat(first).hasSize(16 + 2);
		assertThat(second).hasSize(16 + 2);
	}

	@Test
	public void testSelectInPartsOfACardWhichDoesNotAssumeAnLeAnswersAGetResponseWithoutLeWithNone() throws Exception {
		// as the default card does, and the card of Fidesmo: no data, and 61xx that there is more
		EmulatedMts7Card inParts = newCard().withLeAssumed(false).withSelectApplication(select -> select.inParts(16)).build();
		inParts.transceive(SELECT);

		byte[] response = inParts.transceive(hexStringToByteArray("00C00000"));

		assertThat(response).hasSize(2);
		assertThat(response[0]).isEqualTo((byte) 0x61);
	}

	@Test
	public void testGetNextDataInPartsLostInTheMiddle() throws Exception {
		// lost at the second GET RESPONSE
		EmulatedMts7Card lost = newLongCard().withGetMobileTicketBundle(bundle -> bundle.lostInTheMiddle(2).inParts(50)).build();
		lost.transceive(SELECT);

		byte[] first = lost.transceive(GET_NEXT_DATA);
		byte[] second = lost.transceive(GET_RESPONSE);

		assertThat(first).hasSize(50 + 2);
		assertThat(second).hasSize(50 + 2);
		assertThatThrownBy(() -> lost.transceive(GET_RESPONSE)).hasMessageContaining(EmulatedMts7Card.LOST_MESSAGE);
	}

	// built as another card first: the last of them counts

	@Test
	public void testSelectAfterTheCardOfFidesmo() throws Exception {
		// the lifecycle status 00 right after the application identifier, and a command without Le answered as one with an Le of 00
		EmulatedMts7Card afterFidesmo = EmulatedMts7Card.newBuilder(EmulatedMts7CardIssuer.ec(71, "mtb-prd-20261125"))
				.withSerial(0xF165B70E6CB3L)
				.withSignatureCounter(1)
				.asFidesmoCard()
				.asNorwayPrototype1Card()
				.build();

		byte[] response = afterFidesmo.transceive(SELECT);
		byte[] mtbResponse = afterFidesmo.transceive(hexStringToByteArray("00CC7F21"));

		assertThat(response).isEqualTo(hexStringToByteArray("6429" + APPLICATION_RELATED_DATA + "9000"));
		assertThat(mtbResponse).isEqualTo(withStatus(afterFidesmo.getResources().getMobileTicketBundle(), SUCCESS));
	}

	@Test
	public void testSelectAfterTheCardOfSamtrafiken() throws Exception {
		EmulatedMts7Card afterSamtrafiken = EmulatedMts7Card.newBuilder(EmulatedMts7CardIssuer.ec(71, "mtb-prd-20261125"))
				.withSerial(0xF165B70E6CB3L)
				.withSignatureCounter(1)
				.asSamtrafikenCard()
				.asNorwayPrototype1Card()
				.build();

		byte[] response = afterSamtrafiken.transceive(SELECT);

		assertThat(response).isEqualTo(hexStringToByteArray("6429" + APPLICATION_RELATED_DATA + "9000"));
	}

	@Test
	public void testSelectOfTheOtherCardsAfterTheNorwayPrototype1Card() throws Exception {
		// the lifecycle status after the signature counter, and last, which the Norway prototype 1 card has not: the same data in another order
		EmulatedMts7Card afterNorwayPrototype1 = EmulatedMts7Card.newBuilder(EmulatedMts7CardIssuer.ec(71, "mtb-prd-20261125"))
				.withSerial(0xF165B70E6CB3L)
				.withSignatureCounter(1)
				.asNorwayPrototype1Card()
				.asSamtrafikenCard()
				.build();
		EmulatedMts7Card fidesmoAfterNorwayPrototype1 = EmulatedMts7Card.newBuilder(EmulatedMts7CardIssuer.ec(71, "mtb-prd-20261125"))
				.withSerial(0xF165B70E6CB3L)
				.withSignatureCounter(1)
				.asNorwayPrototype1Card()
				.asFidesmoCard()
				.build();

		byte[] samtrafiken = afterNorwayPrototype1.transceive(SELECT);
		byte[] fidesmo = fidesmoAfterNorwayPrototype1.transceive(SELECT);
		byte[] fidesmoWithoutLe = fidesmoAfterNorwayPrototype1.transceive(hexStringToByteArray("00CC7F21"));

		assertThat(samtrafiken).isEqualTo(hexStringToByteArray("6429" + "6E274F10A0000007810101004700F165B70E6CB3" + "7A0593030000018A0100" + "7F66080202010502020102" + "9000"));
		assertThat(fidesmo).isEqualTo(hexStringToByteArray("6429" + "6E274F10A0000007810101004700F165B70E6CB3" + "7A059303000001" + "7F660802020100020201008A0105" + "9000"));
		// the card of Fidesmo returns none of the MTB to a command without Le, and says that there is more
		assertThat(fidesmoWithoutLe).isEqualTo(new byte[] { 0x61, 0x00 });
	}

}
