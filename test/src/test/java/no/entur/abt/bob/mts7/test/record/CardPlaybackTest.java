package no.entur.abt.bob.mts7.test.record;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.InterruptedIOException;
import java.util.Collections;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;

public class CardPlaybackTest {

	private static final byte[] COMMAND = ByteArrayHexStringConverter.hexStringToByteArray("00CC7F2100");
	private static final byte[] RESPONSE = ByteArrayHexStringConverter.hexStringToByteArray("01029000");

	@Test
	public void testInterruptedWhileWaitingForTheResponse() throws Exception {
		// as when a test is cancelled: the thread stays interrupted, and the exception says why
		CardPlayback playback = new CardPlayback(Collections.<CardInvocation>singletonList(invocation(60_000_000_000L)));

		Thread.currentThread().interrupt();
		try {
			InterruptedIOException e = assertThrows(InterruptedIOException.class, () -> playback.transceive(COMMAND));

			assertThat(e.getCause()).isInstanceOf(InterruptedException.class);
			assertThat(Thread.currentThread().isInterrupted()).isTrue();
		} finally {
			Thread.interrupted();
		}
	}

	@Test
	public void testNegativeDurationIsNoWait() throws Exception {
		// as in a recording which was written by hand
		CardPlayback playback = new CardPlayback(Collections.<CardInvocation>singletonList(invocation(-1_000_000L)));

		assertThat(playback.transceive(COMMAND)).isEqualTo(RESPONSE);
	}

	private static TransceiveInvocation invocation(long duration) {
		TransceiveInvocation invocation = new TransceiveInvocation();
		invocation.setCommand(COMMAND);
		invocation.setResponse(RESPONSE);
		invocation.setDuration(duration);
		invocation.setCompleted(true);
		return invocation;
	}
}
