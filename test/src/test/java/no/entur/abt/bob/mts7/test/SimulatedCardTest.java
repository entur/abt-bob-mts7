package no.entur.abt.bob.mts7.test;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.test.record.CardRecording;
import no.entur.abt.bob.mts7.test.record.TransceiveInvocation;

import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;

public class SimulatedCardTest {

	@Test
	public void testGetApplicationRelatedData() throws Exception {
		byte[] selectApplicationResponse = { (byte) 0x90, 0x00 };
		byte[] getApplicationRelatedDataResponse = ByteArrayHexStringConverter
				.hexStringToByteArray("6E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F660802020105020201029000");
		byte[] mtb = { 0x01, 0x02, 0x03 };
		byte[] internalAuthenticateResponse = { (byte) 0x90, 0x00 };
		SimulatedCard card = new SimulatedCard(selectApplicationResponse, getApplicationRelatedDataResponse, true, 256, mtb, internalAuthenticateResponse);

		byte[] response = card.transceive(ByteArrayHexStringConverter.hexStringToByteArray("00CA006E00"));

		assertThat(response).isEqualTo(getApplicationRelatedDataResponse);
	}

	@Test
	public void testGetApplicationRelatedDataOfCardWithoutIt() throws Exception {
		byte[] selectApplicationResponse = { (byte) 0x90, 0x00 };
		byte[] mtb = { 0x01, 0x02, 0x03 };
		byte[] internalAuthenticateResponse = { (byte) 0x90, 0x00 };
		SimulatedCard card = new SimulatedCard(selectApplicationResponse, true, 256, mtb, internalAuthenticateResponse);

		byte[] response = card.transceive(ByteArrayHexStringConverter.hexStringToByteArray("00CA006E00"));

		assertThat(response).isEqualTo(new byte[] { 0x6A, (byte) 0x88 });
	}

	@Test
	public void testGetDataOfMobileTicketBundle() throws Exception {
		byte[] selectApplicationResponse = { (byte) 0x90, 0x00 };
		byte[] mtb = { 0x01, 0x02, 0x03 };
		byte[] internalAuthenticateResponse = { (byte) 0x90, 0x00 };
		SimulatedCard card = new SimulatedCard(selectApplicationResponse, true, 256, mtb, internalAuthenticateResponse);

		byte[] response = card.transceive(ByteArrayHexStringConverter.hexStringToByteArray("00CA7F2100"));

		assertThat(response).isEqualTo(new byte[] { 0x01, 0x02, 0x03, (byte) 0x90, 0x00 });
	}

	@Test
	public void testGetNextDataOfMobileTicketBundle() throws Exception {
		byte[] selectApplicationResponse = { (byte) 0x90, 0x00 };
		byte[] mtb = { 0x01, 0x02, 0x03 };
		byte[] internalAuthenticateResponse = { (byte) 0x90, 0x00 };
		SimulatedCard card = new SimulatedCard(selectApplicationResponse, true, 256, mtb, internalAuthenticateResponse);

		byte[] response = card.transceive(ByteArrayHexStringConverter.hexStringToByteArray("00CC7F2100"));

		assertThat(response).isEqualTo(new byte[] { 0x01, 0x02, 0x03, (byte) 0x90, 0x00 });
	}

	@Test
	public void testLeOfGetResponse() throws Exception {
		// the MTB in parts of up to the Le of each command: 2 bytes, then the rest
		SimulatedCard card = new SimulatedCard(new byte[] { (byte) 0x90, 0x00 }, true, 256, new byte[] { 0x01, 0x02, 0x03 }, new byte[] { (byte) 0x90, 0x00 });

		assertThat(card.transceive(ByteArrayHexStringConverter.hexStringToByteArray("00CC7F2102"))).isEqualTo(new byte[] { 0x01, 0x02, 0x61, 0x01 });
		assertThat(card.transceive(ByteArrayHexStringConverter.hexStringToByteArray("00C0000000"))).isEqualTo(new byte[] { 0x03, (byte) 0x90, 0x00 });
	}

	@Test
	public void testExtendedLengthOnlyIfSupported() throws Exception {
		// an extended Le, and an internal authenticate with its challenge in extended length, which has a zero byte where a short command has its Lc
		byte[] extendedLe = ByteArrayHexStringConverter.hexStringToByteArray("00CC7F21000000");
		byte[] extendedInternalAuthenticate = ByteArrayHexStringConverter.hexStringToByteArray("0088000000000201020000");
		byte[] internalAuthenticateResponse = { 0x0A, 0x0B, (byte) 0x90, 0x00 };

		SimulatedCard card = new SimulatedCard(new byte[] { (byte) 0x90, 0x00 }, true, 256, new byte[] { 0x01, 0x02, 0x03 }, internalAuthenticateResponse);
		assertThat(card.transceive(extendedLe)).isEqualTo(new byte[] { 0x01, 0x02, 0x03, (byte) 0x90, 0x00 });
		assertThat(card.transceive(extendedInternalAuthenticate)).isEqualTo(internalAuthenticateResponse);

		SimulatedCard shortOnly = new SimulatedCard(new byte[] { (byte) 0x90, 0x00 }, false, 256, new byte[] { 0x01, 0x02, 0x03 }, internalAuthenticateResponse);
		assertThat(shortOnly.transceive(extendedLe)).isEqualTo(SimulatedCard.WRONG_LENGTH);
		assertThat(shortOnly.transceive(extendedInternalAuthenticate)).isEqualTo(SimulatedCard.WRONG_LENGTH);
	}

	@Test
	public void testWhatIsNotACommandApdu() throws Exception {
		// shorter than a header, or with an Lc which is longer than the data, is answered as by a card, rather than with an exception
		SimulatedCard card = new SimulatedCard(new byte[] { (byte) 0x90, 0x00 }, true, 256, new byte[] { 0x01, 0x02, 0x03 }, new byte[] { (byte) 0x90, 0x00 });

		assertThat(card.transceive(new byte[] { 0x00, (byte) 0xCC })).isEqualTo(SimulatedCard.WRONG_LENGTH);
		assertThat(card.transceive(ByteArrayHexStringConverter.hexStringToByteArray("00880000200102"))).isEqualTo(SimulatedCard.WRONG_LENGTH);
	}


	@Test
	public void testRecordingWithSelectAndInternalAuthenticateInParts() throws Exception {
		// as the card sent them: 61xx, and the rest to GET RESPONSE. The MTB is 01 02 03 in one response.
		CardRecording recording = new CardRecording();
		add(recording, "00A4040006A0000007810100", "AABB6102");
		add(recording, "00C0000000", "CCDD9000");
		add(recording, "00CC7F2100", "0102039000");
		add(recording, "0088000020" + "00".repeat(32) + "00", "1122336102");
		add(recording, "00C0000000", "44559000");

		SimulatedCard card = new SimulatedCard(recording, false, 256, new byte[] { 0x01, 0x02, 0x03 });

		assertThat(card.transceive(ByteArrayHexStringConverter.hexStringToByteArray("00A4040006A0000007810100")))
				.isEqualTo(ByteArrayHexStringConverter.hexStringToByteArray("AABBCCDD9000"));
		assertThat(card.transceive(ByteArrayHexStringConverter.hexStringToByteArray("0088000020" + "00".repeat(32) + "00")))
				.isEqualTo(ByteArrayHexStringConverter.hexStringToByteArray("112233" + "4455" + "9000"));
	}

	@Test
	public void testRecordingWithSelectWhichTheCardAskedToBeSentAgainWithAnotherLe() throws Exception {
		// the card rejected the first SELECT with the Le which it asks for (6C04), and answered the one which the reader sent again with it
		CardRecording recording = new CardRecording();
		add(recording, "00A4040006A0000007810100", "6C04");
		add(recording, "00A4040006A0000007810104", "AABBCCDD9000");
		add(recording, "00CC7F2100", "0102039000");
		add(recording, "0088000020" + "00".repeat(32) + "00", "11229000");

		SimulatedCard card = new SimulatedCard(recording, false, 256, new byte[] { 0x01, 0x02, 0x03 });

		assertThat(card.transceive(ByteArrayHexStringConverter.hexStringToByteArray("00A4040006A0000007810100")))
				.isEqualTo(ByteArrayHexStringConverter.hexStringToByteArray("AABBCCDD9000"));
	}

	private static void add(CardRecording recording, String command, String response) {
		TransceiveInvocation invocation = new TransceiveInvocation();
		invocation.setCommand(ByteArrayHexStringConverter.hexStringToByteArray(command));
		invocation.setResponse(ByteArrayHexStringConverter.hexStringToByteArray(response));
		recording.add(invocation);
	}
}
