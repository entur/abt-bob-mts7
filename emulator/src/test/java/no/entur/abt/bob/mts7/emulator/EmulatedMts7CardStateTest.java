package no.entur.abt.bob.mts7.emulator;

import static no.entur.abt.bob.mts7.emulator.assertions.EmulatedMts7CardAssertions.assertThat;
import static no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter.hexStringToByteArray;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Arrays;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.apdu.CommandAPDU;


/**
 * What the card keeps track of from one command to the next: whether its application is selected, and whether its MTB has been returned. The answers are
 * those of a card on a reader, to the same commands. And what a test is told when it asks for something which did not happen.
 */

public class EmulatedMts7CardStateTest {

	private static final byte[] SUCCESS = { (byte) 0x90, 0x00 };
	private static final byte[] WRONG_LENGTH = { 0x67, 0x00 };
	private static final byte[] FILE_NOT_FOUND = { 0x6A, (byte) 0x82 };
	private static final byte[] REFERENCED_DATA_NOT_FOUND = { 0x6A, (byte) 0x88 };
	private static final byte[] CLASS_NOT_SUPPORTED = { 0x6E, 0x00 };
	private static final byte[] NO_PRECISE_DIAGNOSIS = { 0x6F, 0x00 };

	// as a reader sends them
	private static final byte[] SELECT = hexStringToByteArray("00A4040006A0000007810100");
	private static final byte[] GET_APPLICATION_RELATED_DATA = hexStringToByteArray("00CA006E00");
	private static final byte[] GET_NEXT_DATA = hexStringToByteArray("00CC7F2100");
	private static final byte[] GET_NEXT_DATA_EXTENDED_LENGTH = hexStringToByteArray("00CC7F21000000");
	private static final byte[] GET_RESPONSE = hexStringToByteArray("00C0000000");
	private static final byte[] GET_NEXT_DATA_WITH_LE_OF_SIXTEEN = hexStringToByteArray("00CC7F2110");
	private static final byte[] INTERNAL_AUTHENTICATE = hexStringToByteArray("0088000020" + "0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20" + "00");

	// as a reader does not send them
	private static final byte[] GET_DATA = hexStringToByteArray("00CA7F21000000");
	// the payment system environment of a contactless payment card (2PAY.SYS.DDF01)
	private static final byte[] SELECT_ANOTHER_APPLICATION = hexStringToByteArray("00A404000E325041592E5359532E444446303100");

	private static EmulatedMts7CardIssuer issuer;

	@BeforeAll
	public static void createIssuer() throws Exception {
		issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
	}

	// select

	@Test
	public void testSelectOfTheApplication() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		byte[] response = card.transceive(SELECT);

		assertThat(response).endsWith(SUCCESS);
		assertThat(response.length).isGreaterThan(SUCCESS.length);
	}

	@Test
	public void testSelectOfTheProvider() throws Exception {
		// the registered application provider identifier only
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		byte[] response = card.transceive(hexStringToByteArray("00A4040005A00000078100"));

		assertThat(response).endsWith(SUCCESS);
		assertThat(response.length).isGreaterThan(SUCCESS.length);
	}

	@Test
	public void testSelectOfTheApplicationWithItsVersion() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		byte[] response = card.transceive(hexStringToByteArray("00A4040007A000000781010100"));

		assertThat(response).endsWith(SUCCESS);
		assertThat(response.length).isGreaterThan(SUCCESS.length);
	}

	@Test
	public void testSelectOfTheApplicationWithAnotherVersion() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		byte[] response = card.transceive(hexStringToByteArray("00A4040007A000000781010200"));

		assertThat(response).isEqualTo(FILE_NOT_FOUND);
	}

	@Test
	public void testSelectOfAnotherApplicationOfTheProvider() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		byte[] response = card.transceive(hexStringToByteArray("00A4040006A0000007810200"));

		assertThat(response).isEqualTo(FILE_NOT_FOUND);
	}

	@Test
	public void testSelectOfTheStartOfTheProvider() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		byte[] response = card.transceive(hexStringToByteArray("00A4040003A0000000"));

		assertThat(response).isEqualTo(FILE_NOT_FOUND);
	}

	@Test
	public void testSelectOfTheWholeApplicationIdentifier() throws Exception {
		// with the participant identifier and the serial of the card: a card on a reader did not know itself by that name
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSerial(0x175F96B61DL)
				.build();

		byte[] response = card.transceive(hexStringToByteArray("00A4040010A0000007810101000A0000175F96B61D00"));

		assertThat(response).isEqualTo(FILE_NOT_FOUND);
	}

	@Test
	public void testSelectOfAnotherApplication() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		byte[] response = card.transceive(SELECT_ANOTHER_APPLICATION);

		assertThat(response).isEqualTo(FILE_NOT_FOUND);
	}

	// commands of the application, which is not selected

	@Test
	public void testGetApplicationRelatedDataWithoutSelect() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		byte[] response = card.transceive(GET_APPLICATION_RELATED_DATA);

		assertThat(response).isEqualTo(REFERENCED_DATA_NOT_FOUND);
	}

	@Test
	public void testGetDataWithoutSelect() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		byte[] response = card.transceive(GET_DATA);

		assertThat(response).isEqualTo(REFERENCED_DATA_NOT_FOUND);
	}

	@Test
	public void testGetNextDataWithoutSelect() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		byte[] response = card.transceive(GET_NEXT_DATA);

		assertThat(response).isEqualTo(CLASS_NOT_SUPPORTED);
	}

	@Test
	public void testInternalAuthenticateWithoutSelect() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		byte[] response = card.transceive(INTERNAL_AUTHENTICATE);

		assertThat(response).isEqualTo(CLASS_NOT_SUPPORTED);
		assertThat(card.getResources().getSignatureCounter()).isEqualTo(0);
	}

	@Test
	public void testGetResponseWithoutSelect() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		byte[] response = card.transceive(GET_RESPONSE);

		assertThat(response).isEqualTo(CLASS_NOT_SUPPORTED);
	}

	@Test
	public void testGetNextDataAfterSelectOfAnotherApplicationOnly() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.transceive(SELECT_ANOTHER_APPLICATION);

		byte[] response = card.transceive(GET_NEXT_DATA);

		assertThat(response).isEqualTo(CLASS_NOT_SUPPORTED);
	}

	@Test
	public void testGetApplicationRelatedDataAfterSelectOfAnotherApplication() throws Exception {
		// the card does not have the other application, so its own application is still selected
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.transceive(SELECT);
		card.transceive(SELECT_ANOTHER_APPLICATION);

		byte[] response = card.transceive(GET_APPLICATION_RELATED_DATA);

		assertThat(response).endsWith(SUCCESS);
		assertThat(response.length).isGreaterThan(SUCCESS.length);
	}

	// the card has one MTB

	@Test
	public void testGetNextDataAfterTheMobileTicketBundle() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.transceive(SELECT);
		byte[] first = card.transceive(GET_NEXT_DATA_EXTENDED_LENGTH);

		byte[] second = card.transceive(GET_NEXT_DATA_EXTENDED_LENGTH);

		assertThat(first).endsWith(SUCCESS);
		assertThat(second).isEqualTo(REFERENCED_DATA_NOT_FOUND);
	}

	@Test
	public void testGetNextDataAfterTheStartOfTheMobileTicketBundle() throws Exception {
		// the card has started to return its MTB, and the reader does not get the rest of it: there is no next all the same
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withExtendedLength(false)
				.withMaximumResponseLength(200)
				.build();
		card.transceive(SELECT);
		byte[] start = card.transceive(GET_NEXT_DATA);

		byte[] next = card.transceive(GET_NEXT_DATA);

		assertThat(start[start.length - 2]).isEqualTo((byte) 0x61);
		assertThat(next).isEqualTo(REFERENCED_DATA_NOT_FOUND);
	}

	@Test
	public void testGetResponseAfterNoNextData() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.transceive(SELECT);
		card.transceive(GET_NEXT_DATA_EXTENDED_LENGTH);
		card.transceive(GET_NEXT_DATA_EXTENDED_LENGTH);

		byte[] response = card.transceive(GET_RESPONSE);

		assertThat(response).isEqualTo(NO_PRECISE_DIAGNOSIS);
	}

	@Test
	public void testGetResponseAfterRejectedLengths() throws Exception {
		byte[] data = { 0x11, 0x22, 0x33, 0x44 };
		GetMobileTicketBundle handler = new GetMobileTicketBundle() {
			@Override
			public byte[] command(byte[] command) {
				return StatusWords.more(data.length);
			}

			@Override
			public byte[] getResponse(byte[] command) {
				CommandAPDU apdu = new CommandAPDU(command);
				if (apdu.isExtendedLength()) {
					return WRONG_LENGTH;
				}
				if (apdu.getNe() != data.length) {
					return StatusWords.wrongLe(data.length);
				}
				return StatusWords.success(data);
			}
		};
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).withGetMobileTicketBundle(mtb -> mtb.handler(handler)).build();
		card.transceive(SELECT);

		assertThat(card.transceive(GET_NEXT_DATA)).isEqualTo(StatusWords.more(data.length));
		assertThat(card.transceive(hexStringToByteArray("00C00000000000"))).isEqualTo(WRONG_LENGTH);
		assertThat(card.transceive(GET_RESPONSE)).isEqualTo(StatusWords.wrongLe(data.length));
		assertThat(card.transceive(hexStringToByteArray("00C0000004"))).isEqualTo(StatusWords.success(data));
		assertThat(card.transceive(GET_RESPONSE)).isEqualTo(NO_PRECISE_DIAGNOSIS);
	}

	@Test
	public void testGetNextDataAfterCardRejectedTheLength() throws Exception {
		// the card has not started to return its MTB when it rejects the length of the command, so the reader gets it when it asks again
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.retried())
				.build();

		card.read();

		assertThat(card.getResponses()).doesNotContain(REFERENCED_DATA_NOT_FOUND);
	}

	@Test
	public void testGetNextDataAfterTheMobileTicketBundleAndSelect() throws Exception {
		// select starts over, as when the card is read again
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.transceive(SELECT);
		byte[] first = card.transceive(GET_NEXT_DATA_EXTENDED_LENGTH);
		card.transceive(SELECT);

		byte[] again = card.transceive(GET_NEXT_DATA_EXTENDED_LENGTH);

		assertThat(again).isEqualTo(first);
	}

	@Test
	public void testGetNextDataAfterTheMobileTicketBundleAndSelectOfAnotherApplication() throws Exception {
		// also a select of something which the card does not have starts over
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.transceive(SELECT);
		byte[] first = card.transceive(GET_NEXT_DATA_EXTENDED_LENGTH);
		card.transceive(SELECT_ANOTHER_APPLICATION);

		byte[] again = card.transceive(GET_NEXT_DATA_EXTENDED_LENGTH);

		assertThat(again).isEqualTo(first);
	}

	@Test
	public void testGetDataAfterTheMobileTicketBundle() throws Exception {
		// GET DATA is of the first occurrence, whatever was returned before
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.transceive(SELECT);
		byte[] first = card.transceive(GET_NEXT_DATA_EXTENDED_LENGTH);

		byte[] again = card.transceive(GET_DATA);

		assertThat(again).isEqualTo(first);
	}

	@Test
	public void testGetNextDataAfterGetData() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.transceive(SELECT);
		card.transceive(GET_DATA);

		byte[] next = card.transceive(GET_NEXT_DATA_EXTENDED_LENGTH);

		assertThat(next).isEqualTo(REFERENCED_DATA_NOT_FOUND);
	}

	@Test
	public void testCardIsReadTwice() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.read();

		card.read();

		assertThat(card).hasStoppedTheReaderIn(2);
	}

	// the challenge is 32 bytes

	@Test
	public void testInternalAuthenticateWithChallengeOfSixteenBytes() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("0088000010" + "0102030405060708090A0B0C0D0E0F10" + "00"));

		assertThat(response).isEqualTo(WRONG_LENGTH);
		assertThat(card.getResources().getSignatureCounter()).isEqualTo(0);
	}

	@Test
	public void testInternalAuthenticateWithoutChallenge() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("0088000000"));

		assertThat(response).isEqualTo(WRONG_LENGTH);
		assertThat(card.getResources().getSignatureCounter()).isEqualTo(0);
	}

	@Test
	public void testInternalAuthenticateCountsTheSignature() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.transceive(SELECT);

		byte[] response = card.transceive(INTERNAL_AUTHENTICATE);

		assertThat(response).endsWith(SUCCESS);
		assertThat(card.getResources().getSignatureCounter()).isEqualTo(1);
	}

	// extended length is for the data which the card returns: the card on the reader did not take a command which need not be long with it

	@Test
	public void testInternalAuthenticateWithExtendedLength() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.transceive(SELECT);

		byte[] response = card
				.transceive(hexStringToByteArray("00880000" + "000020" + "0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20" + "0000"));

		assertThat(response).isEqualTo(WRONG_LENGTH);
		assertThat(card.getResources().getSignatureCounter()).isEqualTo(0);
	}

	@Test
	public void testInternalAuthenticateAfterOneWithExtendedLength() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.transceive(SELECT);
		card.transceive(hexStringToByteArray("00880000" + "000020" + "0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20" + "0000"));

		byte[] response = card.transceive(INTERNAL_AUTHENTICATE);

		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testSelectWithExtendedLength() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		byte[] response = card.transceive(hexStringToByteArray("00A40400" + "000006" + "A00000078101" + "0000"));

		assertThat(response).isEqualTo(FILE_NOT_FOUND);
	}

	@Test
	public void testSelectWithExtendedLengthAfterSelect() throws Exception {
		// the application, which is selected, says that the length is wrong
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00A40400" + "000006" + "A00000078101" + "0000"));

		assertThat(response).isEqualTo(WRONG_LENGTH);
	}

	@Test
	public void testGetApplicationRelatedDataAfterSelectAndSelectWithExtendedLength() throws Exception {
		// what was selected still is
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.transceive(SELECT);
		card.transceive(hexStringToByteArray("00A40400" + "000006" + "A00000078101" + "0000"));

		byte[] response = card.transceive(GET_APPLICATION_RELATED_DATA);

		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testGetApplicationRelatedDataAfterSelectAndSelectOfANameWhichIsTooLong() throws Exception {
		// what was selected still is
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.transceive(SELECT);
		card.transceive(hexStringToByteArray("00A4040011A0000007810101000A0000175F96B61D0000"));

		byte[] response = card.transceive(GET_APPLICATION_RELATED_DATA);

		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testCommandOfAnotherClassWithoutSelect() throws Exception {
		// answered as the command of the class of the application is: the class is not looked at
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		byte[] response = card.transceive(hexStringToByteArray("80CA006E00"));

		assertThat(response).isEqualTo(hexStringToByteArray("6A88"));
	}

	@Test
	public void testGetApplicationRelatedDataAfterCommandOfAnotherClass() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.transceive(SELECT);
		card.transceive(hexStringToByteArray("80CA006E00"));

		byte[] response = card.transceive(GET_APPLICATION_RELATED_DATA);

		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testGetNextDataWithExtendedLength() throws Exception {
		// which the card on the reader did take
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.transceive(SELECT);

		byte[] response = card.transceive(GET_NEXT_DATA_EXTENDED_LENGTH);

		assertThat(response).endsWith(SUCCESS);
	}

	// the rest of what a reader is not to send

	@Test
	public void testSelectOfANameWhichIsLongerThanAnApplicationIdentifier() throws Exception {
		// 17 bytes
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		byte[] response = card.transceive(hexStringToByteArray("00A4040011A0000007810101000A0000175F96B61D0000"));

		assertThat(response).isEqualTo(WRONG_LENGTH);
	}

	@Test
	public void testCommandOfAnotherClass() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("80CA006E00"));

		assertThat(response).isEqualTo(hexStringToByteArray("6D00"));
	}

	@Test
	public void testGetResponseAfterAResponseWhichWasComplete() throws Exception {
		// there is nothing left
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.transceive(SELECT);
		card.transceive(GET_APPLICATION_RELATED_DATA);

		byte[] response = card.transceive(GET_RESPONSE);

		assertThat(response).isEqualTo(hexStringToByteArray("6F00"));
	}

	// a test which asks for something which does not happen is told

	@Test
	public void testLostInTheMiddleOfMobileTicketBundleWhichIsReturnedAtOnce() throws Exception {
		// with extended length, the card returns its MTB in one response, so there is no GET RESPONSE to be lost at
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.lostInTheMiddle(2))
				.build();

		assertThatThrownBy(() -> card.read()).isInstanceOf(IllegalStateException.class);
	}

	@Test
	public void testLostInTheMiddleOfMobileTicketBundleWhichIsReturnedBeforeTheCardIsLost() throws Exception {
		// the MTB is returned in fewer GET RESPONSE commands than a hundred
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withExtendedLength(false)
				.withMaximumResponseLength(50)
				.withGetMobileTicketBundle(mtb -> mtb.lostInTheMiddle(100))
				.build();

		assertThatThrownBy(() -> card.read()).isInstanceOf(IllegalStateException.class);
	}

	@Test
	public void testLostInTheMiddleOfMobileTicketBundle() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withExtendedLength(false)
				.withMaximumResponseLength(50)
				.withGetMobileTicketBundle(mtb -> mtb.lostInTheMiddle(2))
				.build();

		assertThatThrownBy(() -> card.read()).hasMessageContaining(EmulatedMts7Card.LOST_MESSAGE);
	}

	@Test
	public void testPartsAreWithinTheLeOfGetResponse() throws Exception {
		// in parts of 50 bytes, but a GET RESPONSE with an Le of 16 gets 16, and one without Le none, as for any command
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.inParts(50))
				.build();
		card.transceive(SELECT);

		byte[] first = card.transceive(GET_NEXT_DATA);
		byte[] sixteen = card.transceive(hexStringToByteArray("00C0000010"));
		byte[] none = card.transceive(hexStringToByteArray("00C00000"));
		byte[] fifty = card.transceive(GET_RESPONSE);

		byte[] mtb = card.getResources().getMobileTicketBundle();
		assertThat(first).hasSize(50 + 2);
		assertThat(sixteen).hasSize(16 + 2);
		assertThat(Arrays.copyOf(sixteen, 16)).isEqualTo(Arrays.copyOfRange(mtb, 50, 66));
		assertThat(none).hasSize(2);
		assertThat(none[0]).isEqualTo((byte) 0x61);
		assertThat(fifty).hasSize(50 + 2);
		assertThat(Arrays.copyOf(fifty, 50)).isEqualTo(Arrays.copyOfRange(mtb, 66, 116));
	}

	@Test
	public void testPartsOfCardWhichIgnoresLeAreAsForAnLeOf00() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withLeIgnored(true)
				.withGetMobileTicketBundle(mtb -> mtb.inParts(50))
				.build();
		card.transceive(SELECT);

		card.transceive(GET_NEXT_DATA);
		byte[] second = card.transceive(hexStringToByteArray("00C0000010"));

		assertThat(second).hasSize(50 + 2);
	}

	@Test
	public void testLostInTheMiddleOfMobileTicketBundleInParts() throws Exception {
		// with extended length, but in parts of 50 bytes: the card is lost at the second GET RESPONSE which the reader sends
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.lostInTheMiddle(2).inParts(50))
				.build();

		assertThatThrownBy(() -> card.read()).hasMessageContaining(EmulatedMts7Card.LOST_MESSAGE);
		// select, get next data and a get response were answered, and the second get response was not
		assertThat(card.getCommands()).hasSize(4);
		assertThat(card.getResponses()).hasSize(3);
	}

	@Test
	public void testInPartsAndLostInTheMiddleOfMobileTicketBundle() throws Exception {
		// chosen the other way around
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.inParts(50).lostInTheMiddle(2))
				.build();

		assertThatThrownBy(() -> card.read()).hasMessageContaining(EmulatedMts7Card.LOST_MESSAGE);
		assertThat(card.getCommands()).hasSize(4);
		assertThat(card.getResponses()).hasSize(3);
	}

	@Test
	public void testLostInTheMiddleOfMobileTicketBundleInPartsWhichAreReturnedBeforeTheCardIsLost() throws Exception {
		// in two or three parts, so there is no hundredth GET RESPONSE
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.lostInTheMiddle(100).inParts(200))
				.build();

		assertThatThrownBy(() -> card.read()).isInstanceOf(IllegalStateException.class);
	}

	@Test
	public void testCardWhichWasNotReadHasNotStoppedTheReader() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		assertThatThrownBy(() -> assertThat(card).hasStoppedTheReader()).isInstanceOf(AssertionError.class);
	}

	@Test
	public void testCardWhichWasReadHasStoppedTheReader() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.read();

		assertThat(card).hasStoppedTheReader();
	}

	// Le: at most Le bytes are returned (ISO/IEC 7816-4), or as a card on a reader did, as much as to an Le of 00

	@Test
	public void testGetNextDataWithAnLeOfSixteen() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		byte[] mtb = card.getResources().getMobileTicketBundle();
		card.transceive(SELECT);

		byte[] response = card.transceive(GET_NEXT_DATA_WITH_LE_OF_SIXTEEN);

		assertThat(response).hasSize(16 + 2);
		assertThat(response).startsWith(Arrays.copyOf(mtb, 16));
		assertThat(response[16]).isEqualTo((byte) 0x61);
	}

	@Test
	public void testGetNextDataWithAnLeOfSixteenWhichIsIgnored() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withLeIgnored(true)
				.build();
		byte[] mtb = card.getResources().getMobileTicketBundle();
		int length = Math.min(mtb.length, 256);
		card.transceive(SELECT);

		byte[] response = card.transceive(GET_NEXT_DATA_WITH_LE_OF_SIXTEEN);

		assertThat(length).isGreaterThan(16);
		assertThat(response).hasSize(length + 2);
		assertThat(response).startsWith(Arrays.copyOf(mtb, length));
	}

	@Test
	public void testGetNextDataInExtendedLengthWithAnLeOfSixteenWhichIsIgnored() throws Exception {
		// all of the MTB, which is less than the maximum response length of the card
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withLeIgnored(true)
				.build();
		byte[] mtb = card.getResources().getMobileTicketBundle();
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CC7F21000010"));

		assertThat(mtb.length).isLessThan(card.getResources().getMaximumResponseLength());
		assertThat(response).hasSize(mtb.length + 2);
		assertThat(response).startsWith(mtb);
		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testGetResponseWithAnLeOfOneWhichIsIgnored() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withExtendedLength(false)
				.withMaximumResponseLength(200)
				.withLeIgnored(true)
				.build();
		byte[] mtb = card.getResources().getMobileTicketBundle();
		card.transceive(SELECT);
		card.transceive(GET_NEXT_DATA);

		byte[] response = card.transceive(hexStringToByteArray("00C0000001"));

		assertThat(mtb.length).isBetween(202, 400);
		assertThat(response).hasSize(mtb.length - 200 + 2);
		assertThat(response).startsWith(Arrays.copyOfRange(mtb, 200, mtb.length));
		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testGetResponseWithoutLeWhichIsIgnored() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withExtendedLength(false)
				.withMaximumResponseLength(200)
				.withLeIgnored(true)
				.build();
		byte[] mtb = card.getResources().getMobileTicketBundle();
		card.transceive(SELECT);
		card.transceive(GET_NEXT_DATA);

		byte[] response = card.transceive(hexStringToByteArray("00C00000"));

		assertThat(response).hasSize(mtb.length - 200 + 2);
		assertThat(response).startsWith(Arrays.copyOfRange(mtb, 200, mtb.length));
		assertThat(response).endsWith(SUCCESS);
	}

	@Test
	public void testGetNextDataWithoutLe() throws Exception {
		// nothing is expected, so nothing of the MTB is returned, and there is more
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CC7F21"));

		assertThat(response).hasSize(2);
		assertThat(response[0]).isEqualTo((byte) 0x61);
	}

	@Test
	public void testGetNextDataWithoutLeWhichIsIgnored() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withLeIgnored(true)
				.build();
		byte[] mtb = card.getResources().getMobileTicketBundle();
		int length = Math.min(mtb.length, 256);
		card.transceive(SELECT);

		byte[] response = card.transceive(hexStringToByteArray("00CC7F21"));

		assertThat(response).hasSize(length + 2);
		assertThat(response).startsWith(Arrays.copyOf(mtb, length));
	}

	@Test
	public void testResponsesWithinLengthsOfACardWhichIgnoresLe() throws Exception {
		// more than the Le of 16, and within what a command in short length has room for
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withLeIgnored(true)
				.build();
		card.transceive(SELECT);

		card.transceive(GET_NEXT_DATA_WITH_LE_OF_SIXTEEN);

		assertThat(card).hasResponsesWithinLengths();
	}

	@Test
	public void testResponsesNotWithinLengths() throws Exception {
		// a card which is not built to ignore Le, with a handler which returns more than Le
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.response(new byte[] { 1, 2, 3, 4, (byte) 0x90, 0x00 }))
				.build();
		card.transceive(SELECT);

		card.transceive(hexStringToByteArray("00CC7F2102"));

		assertThatThrownBy(() -> assertThat(card).hasResponsesWithinLengths()).isInstanceOf(AssertionError.class);
	}

	@Test
	public void testReadOfACardWhichIgnoresLe() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withExtendedLength(false)
				.withMaximumResponseLength(200)
				.withLeIgnored(true)
				.build();

		card.read();

		assertThat(card).hasResponsesWithinLengths();
	}

}
