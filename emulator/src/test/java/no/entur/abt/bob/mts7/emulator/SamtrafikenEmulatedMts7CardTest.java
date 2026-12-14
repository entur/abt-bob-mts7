package no.entur.abt.bob.mts7.emulator;

import static no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter.hexStringToByteArray;
import static org.assertj.core.api.Assertions.assertThat;

import java.util.Arrays;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The emulated card built {@linkplain EmulatedMts7Card.Builder#asSamtrafikenCard() as the card of Samtrafiken}, with the commands which were sent to that
 * card on a reader, and what it answered: the status word and the number of bytes. The MTB of that card is 258 bytes, and so is the MTB here, so it comes
 * in two responses: 256 bytes and 2.
 */

public class SamtrafikenEmulatedMts7CardTest {

	private static final byte[] SUCCESS = { (byte) 0x90, 0x00 };
	private static final byte[] WRONG_LENGTH = { 0x67, 0x00 };
	private static final byte[] FILE_NOT_FOUND = { 0x6A, (byte) 0x82 };

	private static final byte[] SELECT = hexStringToByteArray("00A4040006A0000007810100");
	private static final byte[] GET_NEXT_DATA = hexStringToByteArray("00CC7F2100");
	private static final String CHALLENGE = "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F";

	private EmulatedMts7Card card;
	private byte[] mtb;
	private byte[] more;

	@BeforeEach
	public void createCard() throws Exception {
		card = EmulatedMts7Card.newBuilder(EmulatedMts7CardIssuer.ec(10, "10:1"))
				// a key identifier which makes the MTB as long as that of the card on the reader
				.withKeyId("10:1234567890123456789012345678")
				.withSerial(0x175F96B61DL)
				.withSignatureCounter(0x287)
				.asSamtrafikenCard()
				.build();
		mtb = card.getResources().getMobileTicketBundle();
		// what the card answers to the first 256 bytes of its MTB: there are 2 more
		more = new byte[] { 0x61, 0x02 };
	}

	@Test
	public void testMobileTicketBundleIsAsLongAsOnTheReader() {
		assertThat(mtb).hasSize(258);
	}

	// select application

	@Test
	public void testSelect() throws Exception {
		// the response of the card on the reader, to the byte
		byte[] response = card.transceive(SELECT);

		assertThat(response).isEqualTo(hexStringToByteArray("64296E274F10A0000007810101000A0000175F96B61D7A0593030002878A01007F66080202010502020102" + "9000"));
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
		byte[] response = card.transceive(hexStringToByteArray("00A40400000006A000000781010000"));

		assertThat(response).isEqualTo(FILE_NOT_FOUND);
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

		assertThat(response).isEqualTo(hexStringToByteArray("6E274F10A0000007810101000A0000175F96B61D7A0593030002878A01007F66080202010502020102" + "9000"));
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

		assertThat(response).hasSize(41 + 2);
		assertThat(response).endsWith(SUCCESS);
	}

	// the MTB: 256 bytes and 61xx, whatever the command asks for

	@Test
	public void testGetNextData() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(GET_NEXT_DATA);

		assertThat(response).hasSize(256 + 2);
		assertThat(response).startsWith(Arrays.copyOf(mtb, 256));
		assertThat(response).endsWith(more);
	}

	@Test
	public void testGetNextDataWithAnLeOfOne() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CC7F2101"));

		assertThat(response).hasSize(256 + 2);
		assertThat(response).endsWith(more);
	}

	@Test
	public void testGetNextDataWithAnLeOfSixteen() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CC7F2110"));

		assertThat(response).hasSize(256 + 2);
		assertThat(response).endsWith(more);
	}

	@Test
	public void testGetNextDataWithAnLeOf255() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CC7F21FF"));

		assertThat(response).hasSize(256 + 2);
		assertThat(response).endsWith(more);
	}

	@Test
	public void testGetNextDataWithoutLe() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CC7F21"));

		assertThat(response).hasSize(256 + 2);
		assertThat(response).endsWith(more);
	}

	@Test
	public void testGetNextDataInExtendedLength() throws Exception {
		// extended length is accepted, and no more is returned for it
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CC7F21000000"));

		assertThat(response).hasSize(256 + 2);
		assertThat(response).endsWith(more);
	}

	@Test
	public void testGetNextDataInExtendedLengthWithAnLeOfSixteen() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CC7F21000010"));

		assertThat(response).hasSize(256 + 2);
		assertThat(response).endsWith(more);
	}

	@Test
	public void testGetDataOfTheMobileTicketBundleWithAnLeOfSixteen() throws Exception {
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CA7F2110"));

		assertThat(response).hasSize(256 + 2);
		assertThat(response).endsWith(more);
	}

	// the rest of the MTB

	@Test
	public void testGetResponse() throws Exception {
		card.transceive(SELECT);
		card.transceive(GET_NEXT_DATA);

		byte[] response = card.transceive(hexStringToByteArray("00C0000000"));

		assertThat(response).hasSize(2 + 2);
		assertThat(response).startsWith(Arrays.copyOfRange(mtb, 256, mtb.length));
		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testGetResponseWithAnLeOfOne() throws Exception {
		card.transceive(SELECT);
		card.transceive(GET_NEXT_DATA);

		byte[] response = card.transceive(hexStringToByteArray("00C0000001"));

		assertThat(response).hasSize(2 + 2);
		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testGetResponseWithoutLe() throws Exception {
		card.transceive(SELECT);
		card.transceive(GET_NEXT_DATA);

		byte[] response = card.transceive(hexStringToByteArray("00C00000"));

		assertThat(response).hasSize(2 + 2);
		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testGetResponseInExtendedLength() throws Exception {
		card.transceive(SELECT);
		card.transceive(GET_NEXT_DATA);

		byte[] response = card.transceive(hexStringToByteArray("00C00000000000"));

		assertThat(response).hasSize(2 + 2);
		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testGetResponseInExtendedLengthWithAnLeOfOne() throws Exception {
		card.transceive(SELECT);
		card.transceive(GET_NEXT_DATA);

		byte[] response = card.transceive(hexStringToByteArray("00C00000000001"));

		assertThat(response).hasSize(2 + 2);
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
	public void testSignatureCounterAfterASignature() throws Exception {
		// one more for each signature, as on the reader: 000287, then 000288
		card.transceive(SELECT);
		card.transceive(hexStringToByteArray("0088000020" + CHALLENGE + "00"));

		byte[] response = card.transceive(hexStringToByteArray("00CA006E00"));

		assertThat(response).isEqualTo(hexStringToByteArray("6E274F10A0000007810101000A0000175F96B61D7A0593030002888A01007F66080202010502020102" + "9000"));
	}

	// built as the card of Fidesmo first: the last of the two counts

	@Test
	public void testSelectAfterTheCardOfFidesmo() throws Exception {
		// the lifecycle status 00 before the extended length information of 261 and 258 bytes, as on the reader
		EmulatedMts7Card afterFidesmo = EmulatedMts7Card.newBuilder(EmulatedMts7CardIssuer.ec(10, "10:1"))
				.withKeyId("10:1234567890123456789012345678")
				.withSerial(0x175F96B61DL)
				.withSignatureCounter(0x287)
				.asFidesmoCard()
				.asSamtrafikenCard()
				.build();

		byte[] response = afterFidesmo.transceive(SELECT);

		assertThat(response).isEqualTo(hexStringToByteArray("64296E274F10A0000007810101000A0000175F96B61D7A0593030002878A01007F66080202010502020102" + "9000"));
	}

	@Test
	public void testMobileTicketBundleAfterTheCardOfFidesmo() throws Exception {
		// an Issuer Signed Ticket Bundle and maps of definite length, as long as on the reader
		EmulatedMts7Card afterFidesmo = EmulatedMts7Card.newBuilder(EmulatedMts7CardIssuer.ec(10, "10:1"))
				.withKeyId("10:1234567890123456789012345678")
				.asFidesmoCard()
				.asSamtrafikenCard()
				.build();

		byte[] afterFidesmoMtb = afterFidesmo.getResources().getMobileTicketBundle();

		assertThat(afterFidesmoMtb).hasSize(258);
	}

	@Test
	public void testGetNextDataAfterTheCardOfFidesmo() throws Exception {
		// 61 02 for the 2 bytes which are left, and not 61 00
		EmulatedMts7Card afterFidesmo = EmulatedMts7Card.newBuilder(EmulatedMts7CardIssuer.ec(10, "10:1"))
				.withKeyId("10:1234567890123456789012345678")
				.asFidesmoCard()
				.asSamtrafikenCard()
				.build();
		afterFidesmo.transceive(SELECT);

		byte[] response = afterFidesmo.transceive(GET_NEXT_DATA);

		assertThat(response).hasSize(256 + 2);
		assertThat(response).endsWith(more);
	}

}
