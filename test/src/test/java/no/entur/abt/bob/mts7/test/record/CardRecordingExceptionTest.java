package no.entur.abt.bob.mts7.test.record;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;
import no.entur.abt.bob.mts7.test.ListResponseCard;
import no.entur.abt.bob.mts7.test.nfc.Card;
import no.entur.abt.bob.mts7.test.record.bob.Mts7TlvPrettyPrinter;

/**
 * A recording of a card which did not respond, and of connect and close, is read as it was written, and is played back as it was recorded.
 */

public class CardRecordingExceptionTest {

	private static final byte[] SELECT = ByteArrayHexStringConverter.hexStringToByteArray("00A4040006A00000078101");
	private static final byte[] GET_NEXT_DATA = ByteArrayHexStringConverter.hexStringToByteArray("00CC7F21000000");

	private static final byte[] SELECT_RESPONSE = ByteArrayHexStringConverter
			.hexStringToByteArray("64296E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F660802020105020201029000");

	private final CardRecordingFactory factory = new CardRecordingFactory();

	// read as written

	@Test
	public void testRoundtripOfCardWhichDidNotRespond() throws Exception {
		TransceiveInvocation lost = new TransceiveInvocation();
		lost.setCommand(GET_NEXT_DATA);
		lost.setException(new IOException("Tag was lost"));
		lost.setTimestamp(1000);
		lost.completed(1500);
		CardRecording recording = new CardRecording();
		recording.add(lost);
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		factory.write(recording, out);

		CardRecording recovered = factory.read(new ByteArrayInputStream(out.toByteArray()));

		assertThat(recovered).isEqualTo(recording);
		assertThat(recovered.getInvocations().get(0).getException()).isExactlyInstanceOf(IOException.class).hasMessage("Tag was lost");
	}

	@Test
	public void testRoundtripOfExceptionWithoutMessage() throws Exception {
		TransceiveInvocation lost = new TransceiveInvocation();
		lost.setCommand(GET_NEXT_DATA);
		lost.setException(new IOException());
		CardRecording recording = new CardRecording();
		recording.add(lost);
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		factory.write(recording, out);

		CardRecording recovered = factory.read(new ByteArrayInputStream(out.toByteArray()));

		assertThat(recovered).isEqualTo(recording);
		assertThat(recovered.getInvocations().get(0).getException()).isExactlyInstanceOf(IOException.class).hasMessage(null);
	}

	@Test
	public void testRoundtripOfExceptionWhichIsNotAnIOException() throws Exception {
		// what could be written, but not read
		TransceiveInvocation failed = new TransceiveInvocation();
		failed.setCommand(GET_NEXT_DATA);
		failed.setException(new IllegalStateException("Reader is closed"));
		CardRecording recording = new CardRecording();
		recording.add(failed);
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		factory.write(recording, out);

		CardRecording recovered = factory.read(new ByteArrayInputStream(out.toByteArray()));

		assertThat(recovered).isEqualTo(recording);
		Exception exception = recovered.getInvocations().get(0).getException();
		assertThat(exception).isExactlyInstanceOf(RecordedCardException.class).hasMessage("Reader is closed");
		assertThat(((RecordedCardException) exception).getType()).isEqualTo("java.lang.IllegalStateException");
	}

	@Test
	public void testRecordingWhichWasReadIsWrittenAsItWas() throws Exception {
		TransceiveInvocation failed = new TransceiveInvocation();
		failed.setCommand(GET_NEXT_DATA);
		failed.setException(new IllegalStateException("Reader is closed"));
		CardRecording recording = new CardRecording();
		recording.add(failed);
		ByteArrayOutputStream first = new ByteArrayOutputStream();
		factory.write(recording, first);
		CardRecording recovered = factory.read(new ByteArrayInputStream(first.toByteArray()));

		ByteArrayOutputStream second = new ByteArrayOutputStream();
		factory.write(recovered, second);

		assertThat(second.toByteArray()).isEqualTo(first.toByteArray());
	}

	@Test
	public void testInvocationsWithDifferentExceptionsAreNotEqual() {
		TransceiveInvocation lost = new TransceiveInvocation();
		lost.setCommand(GET_NEXT_DATA);
		lost.setException(new IOException("Tag was lost"));

		TransceiveInvocation other = new TransceiveInvocation();
		other.setCommand(GET_NEXT_DATA);
		other.setException(new IOException("Transceive failed"));

		assertThat(lost).isNotEqualTo(other);
	}

	@Test
	public void testRoundtripOfConnectAndClose() throws Exception {
		ConnectInvocation connect = new ConnectInvocation();
		connect.setTimestamp(1000);
		connect.completed(1100);
		TransceiveInvocation select = new TransceiveInvocation();
		select.setCommand(SELECT);
		select.setResponse(SELECT_RESPONSE);
		CloseInvocation close = new CloseInvocation();
		close.setTimestamp(2000);
		close.completed(2100);
		CardRecording recording = new CardRecording();
		recording.add(connect);
		recording.add(select);
		recording.add(close);
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		factory.write(recording, out);

		CardRecording recovered = factory.read(new ByteArrayInputStream(out.toByteArray()));

		assertThat(recovered).isEqualTo(recording);
		assertThat(recovered.getInvocations().get(0)).isInstanceOf(ConnectInvocation.class);
		assertThat(recovered.getInvocations().get(2)).isInstanceOf(CloseInvocation.class);
	}

	// recorded

	@Test
	public void testRecorderRecordsConnect() {
		CardInvocationRecorder recorder = new CardInvocationRecorder();

		ConnectInvocation connect = recorder.onConnect();

		assertThat(recorder.getInvocations()).containsExactly(connect);
	}

	@Test
	public void testRecorderCardRecordsClose() throws Exception {
		ListResponseCard delegate = new ListResponseCard();
		delegate.add(SELECT_RESPONSE);
		CardInvocationRecorderCard card = new CardInvocationRecorderCard(delegate);
		card.transceive(SELECT);

		card.close();

		List<CardInvocation> invocations = card.getInvocations();
		assertThat(invocations).hasSize(2);
		assertThat(invocations.get(0)).isInstanceOf(TransceiveInvocation.class);
		assertThat(invocations.get(1)).isInstanceOf(CloseInvocation.class);
		assertThat(invocations.get(1).isCompleted()).isTrue();
	}

	@Test
	public void testRecorderCardRecordsCardWhichDoesNotRespond() throws Exception {
		Card delegate = command -> {
			throw new IOException("Tag was lost");
		};
		CardInvocationRecorderCard card = new CardInvocationRecorderCard(delegate);

		Throwable thrown = catchThrowable(() -> card.transceive(SELECT));

		assertThat(thrown).isInstanceOf(IOException.class);
		List<CardInvocation> invocations = card.getInvocations();
		assertThat(invocations).hasSize(1);
		assertThat(invocations.get(0).getException()).isSameAs(thrown);
		assertThat(invocations.get(0).isCompleted()).isTrue();
	}

	// played back

	@Test
	public void testPlaybackOfCardWhichDidNotRespond() throws Exception {
		TransceiveInvocation select = new TransceiveInvocation();
		select.setCommand(SELECT);
		select.setResponse(SELECT_RESPONSE);
		TransceiveInvocation lost = new TransceiveInvocation();
		lost.setCommand(GET_NEXT_DATA);
		lost.setException(new IOException("Tag was lost"));
		List<CardInvocation> invocations = new ArrayList<>();
		invocations.add(select);
		invocations.add(lost);
		CardPlayback playback = new CardPlayback(invocations, true);
		playback.transceive(SELECT);

		assertThatThrownBy(() -> playback.transceive(GET_NEXT_DATA)).isExactlyInstanceOf(IOException.class).hasMessage("Tag was lost");
		assertThat(playback.isComplete()).isTrue();
	}

	@Test
	public void testPlaybackOfExceptionWhichIsNotAnIOException() throws Exception {
		// a card throws IOException, so it is thrown as one which says what it was
		TransceiveInvocation failed = new TransceiveInvocation();
		failed.setCommand(GET_NEXT_DATA);
		failed.setException(new IllegalStateException("Reader is closed"));
		List<CardInvocation> invocations = new ArrayList<>();
		invocations.add(failed);
		CardPlayback playback = new CardPlayback(invocations, true);

		Throwable thrown = catchThrowable(() -> playback.transceive(GET_NEXT_DATA));

		assertThat(thrown).isExactlyInstanceOf(RecordedCardException.class).hasMessage("Reader is closed");
		assertThat(((RecordedCardException) thrown).getType()).isEqualTo("java.lang.IllegalStateException");
	}

	@Test
	public void testPlaybackOfRecordingWhichWasRead() throws Exception {
		TransceiveInvocation failed = new TransceiveInvocation();
		failed.setCommand(GET_NEXT_DATA);
		failed.setException(new IllegalStateException("Reader is closed"));
		CardRecording recording = new CardRecording();
		recording.add(failed);
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		factory.write(recording, out);
		CardRecording recovered = factory.read(new ByteArrayInputStream(out.toByteArray()));
		CardPlayback playback = recovered.toPlayback(true);

		Throwable thrown = catchThrowable(() -> playback.transceive(GET_NEXT_DATA));

		assertThat(thrown).isExactlyInstanceOf(RecordedCardException.class).hasMessage("Reader is closed");
		assertThat(((RecordedCardException) thrown).getType()).isEqualTo("java.lang.IllegalStateException");
	}

	@Test
	public void testPlaybackSkipsConnectAndClose() throws Exception {
		TransceiveInvocation select = new TransceiveInvocation();
		select.setCommand(SELECT);
		select.setResponse(SELECT_RESPONSE);
		List<CardInvocation> invocations = new ArrayList<>();
		invocations.add(new ConnectInvocation());
		invocations.add(select);
		invocations.add(new CloseInvocation());
		CardPlayback playback = new CardPlayback(invocations, true);

		byte[] response = playback.transceive(SELECT);

		assertThat(response).isEqualTo(SELECT_RESPONSE);
		assertThat(playback.isComplete()).isTrue();
	}

	@Test
	public void testPlaybackOfMoreCommandsThanWereRecorded() throws Exception {
		TransceiveInvocation select = new TransceiveInvocation();
		select.setCommand(SELECT);
		select.setResponse(SELECT_RESPONSE);
		List<CardInvocation> invocations = new ArrayList<>();
		invocations.add(select);
		invocations.add(new CloseInvocation());
		CardPlayback playback = new CardPlayback(invocations, true);
		playback.transceive(SELECT);

		assertThatThrownBy(() -> playback.transceive(GET_NEXT_DATA)).isInstanceOf(IllegalStateException.class);
	}

	@Test
	public void testPrettyPrintOfCardWhichDidNotRespond() throws Exception {
		TransceiveInvocation select = new TransceiveInvocation();
		select.setCommand(SELECT);
		select.setResponse(SELECT_RESPONSE);
		TransceiveInvocation lost = new TransceiveInvocation();
		lost.setCommand(GET_NEXT_DATA);
		lost.setException(new IOException("Tag was lost"));
		CardRecording recording = new CardRecording();
		recording.add(new ConnectInvocation());
		recording.add(select);
		recording.add(lost);
		recording.add(new CloseInvocation());
		CardRecordingPrettyPrinter prettyPrinter = CardRecordingPrettyPrinter.newBuilder().withPrettyPrinter(Mts7TlvPrettyPrinter.getInstance()).build();

		// does not throw
		prettyPrinter.prettyPrintToStandardOut(recording);
	}

}
