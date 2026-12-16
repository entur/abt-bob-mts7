package no.entur.abt.bob.mts7.test.record;

import static no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter.hexStringToByteArray;
import static no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter.toHexString;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;

import org.junit.jupiter.api.Test;

public class RecordedResponsesTest {

	private static final String SELECT = "00A4040006A0000007810100";
	private static final String SELECT_LE_04 = "00A4040006A0000007810104";
	private static final String GET_NEXT_DATA = "00CC7F2100";
	private static final String GET_NEXT_DATA_EXTENDED = "00CC7F21000000";
	private static final String GET_RESPONSE = "00C0000000";
	private static final String GET_RESPONSE_EXTENDED = "00C00000000000";
	private static final String INTERNAL_AUTHENTICATE = "0088000020" + "00".repeat(32) + "00";

	private static CardRecording recording(String... commandsAndResponses) {
		CardRecording recording = new CardRecording();
		for (int i = 0; i < commandsAndResponses.length; i += 2) {
			TransceiveInvocation invocation = new TransceiveInvocation();
			invocation.setCommand(hexStringToByteArray(commandsAndResponses[i]));
			// no response, as when the card was lost
			invocation.setResponse(commandsAndResponses[i + 1] == null ? null : hexStringToByteArray(commandsAndResponses[i + 1]));
			recording.add(invocation);
		}
		return recording;
	}

	private static String[] hex(List<TransceiveInvocation> exchanges) {
		return exchanges.stream()
				.flatMap(e -> java.util.stream.Stream.of(toHexString(e.getCommand()), e.getResponse() == null ? null : toHexString(e.getResponse())))
				.toArray(String[]::new);
	}

	@Test
	public void testResponsesWhichAreWholeAreAsTheyAre() {
		CardRecording recording = recording(SELECT, "9000", GET_NEXT_DATA, "010203049000", INTERNAL_AUTHENTICATE, "0A0B9000");

		assertThat(hex(RecordedResponses.completeExchanges(recording))).containsExactly(SELECT, "9000", GET_NEXT_DATA, "010203049000", INTERNAL_AUTHENTICATE,
				"0A0B9000");
		assertThat(RecordedResponses.mobileTicketBundle(recording)).isEqualTo(hexStringToByteArray("01020304"));
	}

	@Test
	public void testPartsAreOneResponse() {
		CardRecording recording = recording(SELECT, "6102", "00C0000000", "AABB9000", GET_NEXT_DATA, "010261FF", GET_RESPONSE, "0304610A", GET_RESPONSE,
				"05060708090A0B0C0D0E9000", INTERNAL_AUTHENTICATE, "EEFF9000");

		assertThat(hex(RecordedResponses.completeExchanges(recording))).containsExactly(SELECT, "AABB9000", GET_NEXT_DATA, "01020304" + "05060708090A0B0C0D0E" + "9000",
				INTERNAL_AUTHENTICATE, "EEFF9000");
		assertThat(RecordedResponses.mobileTicketBundle(recording)).isEqualTo(hexStringToByteArray("0102030405060708090A0B0C0D0E"));
	}

	@Test
	public void testGetResponseWhichTheCardRejectsWithAnotherLeToBeTriedIsNotPartOfTheResponse() {
		// an extended Le is rejected (6700), and then the Le which the card asks for (6C02): the rest of the response is still there each time
		CardRecording recording = recording(SELECT, "9000", GET_NEXT_DATA_EXTENDED, "010261FF", GET_RESPONSE_EXTENDED, "6700", GET_RESPONSE, "6C02", "00C0000002",
				"0304610A", GET_RESPONSE, "05060708090A0B0C0D0E9000", INTERNAL_AUTHENTICATE, "EEFF9000");

		assertThat(hex(RecordedResponses.completeExchanges(recording))).containsExactly(SELECT, "9000", GET_NEXT_DATA_EXTENDED,
				"0102" + "0304" + "05060708090A0B0C0D0E" + "9000", INTERNAL_AUTHENTICATE, "EEFF9000");
		assertThat(RecordedResponses.mobileTicketBundle(recording)).isEqualTo(hexStringToByteArray("0102030405060708090A0B0C0D0E"));
	}

	@Test
	public void testGetResponseWhichTheCardRejectsEndsTheResponse() {
		// not for another Le: there is nothing left to get (68 83)
		CardRecording recording = recording(SELECT, "9000", GET_NEXT_DATA, "010261FF", GET_RESPONSE, "6883", INTERNAL_AUTHENTICATE, "EEFF9000");

		assertThat(hex(RecordedResponses.completeExchanges(recording))).containsExactly(SELECT, "9000", GET_NEXT_DATA, "01026883", INTERNAL_AUTHENTICATE,
				"EEFF9000");
		assertThatThrownBy(() -> RecordedResponses.mobileTicketBundle(recording)).isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	public void testCommandWhichTheCardRejectsWithAnotherLeToBeTriedAndWhichIsSentAgainIsNotAnExchange() {
		// the reader sends SELECT again with the Le which the card asks for (6C04), and the response comes in parts; then GET NEXT DATA again with a short
		// Le, after the card rejected an extended Le (6700). The card did not execute the commands which it rejected.
		CardRecording recording = recording(SELECT, "6C04", SELECT_LE_04, "AABB6102", GET_RESPONSE, "CCDD9000", GET_NEXT_DATA_EXTENDED, "6700", GET_NEXT_DATA,
				"01029000", INTERNAL_AUTHENTICATE, "EEFF9000");

		assertThat(hex(RecordedResponses.completeExchanges(recording))).containsExactly(SELECT_LE_04, "AABBCCDD9000", GET_NEXT_DATA, "01029000",
				INTERNAL_AUTHENTICATE, "EEFF9000");
		assertThat(RecordedResponses.mobileTicketBundle(recording)).isEqualTo(hexStringToByteArray("0102"));
	}

	@Test
	public void testCommandWhichTheCardRejectsForItsLengthsAndWhichIsNotSentAgainIsAnExchange() {
		// the reader did not send the commands again: the rejections are the responses to them
		CardRecording recording = recording(SELECT, "9000", GET_NEXT_DATA_EXTENDED, "6700", INTERNAL_AUTHENTICATE, "6C10");

		assertThat(hex(RecordedResponses.completeExchanges(recording))).containsExactly(SELECT, "9000", GET_NEXT_DATA_EXTENDED, "6700", INTERNAL_AUTHENTICATE,
				"6C10");
	}

	@Test
	public void testCommandWithoutResponseIsAnExchange() {
		// the card was lost at the second GET NEXT DATA: the MTB is the one before
		CardRecording recording = recording(SELECT, "9000", GET_NEXT_DATA, "01029000", GET_NEXT_DATA, null);

		assertThat(hex(RecordedResponses.completeExchanges(recording))).containsExactly(SELECT, "9000", GET_NEXT_DATA, "01029000", GET_NEXT_DATA, null);
		assertThat(RecordedResponses.mobileTicketBundle(recording)).isEqualTo(hexStringToByteArray("0102"));

		assertThatThrownBy(() -> RecordedResponses.mobileTicketBundle(recording(SELECT, "9000", GET_NEXT_DATA, null)))
				.isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	public void testAnotherCommandEndsAResponseInParts() {
		// the reader did not ask for the rest: what was returned, with 61xx
		CardRecording recording = recording(SELECT, "9000", GET_NEXT_DATA, "010261FF", INTERNAL_AUTHENTICATE, "EEFF9000");

		assertThat(hex(RecordedResponses.completeExchanges(recording))).containsExactly(SELECT, "9000", GET_NEXT_DATA, "010261FF", INTERNAL_AUTHENTICATE,
				"EEFF9000");
	}

	@Test
	public void testGetResponseWhichDoesNotFollowAResponseInPartsIsACommandOfItsOwn() {
		CardRecording recording = recording(SELECT, "9000", GET_RESPONSE, "6A88", GET_NEXT_DATA, "01029000", GET_RESPONSE, "6A88");

		assertThat(hex(RecordedResponses.completeExchanges(recording))).containsExactly(SELECT, "9000", GET_RESPONSE, "6A88", GET_NEXT_DATA, "01029000",
				GET_RESPONSE, "6A88");
		assertThat(RecordedResponses.mobileTicketBundle(recording)).isEqualTo(hexStringToByteArray("0102"));
	}

	@Test
	public void testTheMobileTicketBundleIsTheLastOneWhichTheCardAnsweredWithSuccess() {
		// the second GET NEXT DATA is rejected (6A88), and does not start the MTB over
		CardRecording recording = recording(SELECT, "9000", GET_NEXT_DATA, "01029000", GET_NEXT_DATA, "6A88");

		assertThat(RecordedResponses.mobileTicketBundle(recording)).isEqualTo(hexStringToByteArray("0102"));
	}

	@Test
	public void testNoMobileTicketBundle() {
		assertThatThrownBy(() -> RecordedResponses.mobileTicketBundle(recording(SELECT, "9000", GET_NEXT_DATA, "6A88"))).isInstanceOf(IllegalArgumentException.class);
	}
}
