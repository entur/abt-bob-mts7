package no.entur.abt.bob.mts7.test.record;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.util.Arrays;
import java.util.List;

import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;
import no.entur.abt.bob.mts7.test.nfc.Card;

/**
 * Card transceive playback with timing and a few safeguards. By default only the start of each command (CLA and INS) is checked, as some commands depend on
 * random values, but the commands can also be required to be exactly as recorded.
 * 
 */

public class CardPlayback implements Card {

	private final List<CardInvocation> invocations;
	private int offset = 0;
	private boolean ignoreDuration;
	private final boolean exactCommands;

	public CardPlayback(List<CardInvocation> invocations) {
		this(invocations, false);
	}

	public CardPlayback(List<CardInvocation> invocations, boolean ignoreDuration) {
		this(invocations, ignoreDuration, false);
	}

	/**
	 * Constructor.
	 *
	 * @param invocations    the recorded invocations
	 * @param ignoreDuration whether to return the responses immediately
	 * @param exactCommands  whether each command must be exactly as recorded, rather than only start with the recorded CLA and INS
	 */

	public CardPlayback(List<CardInvocation> invocations, boolean ignoreDuration, boolean exactCommands) {
		this.invocations = invocations;
		this.ignoreDuration = ignoreDuration;
		this.exactCommands = exactCommands;
	}

	@Override
	public byte[] transceive(byte[] data) throws IOException {
		while (offset < invocations.size()) {
			CardInvocation cardInvocation = invocations.get(offset);
			offset++;

			if (!(cardInvocation instanceof TransceiveInvocation)) {
				// connect or close, which is not a command
				continue;
			}

			if (!ignoreDuration) {
				// not negative, as in a recording which was written by hand
				long duration = Math.max(0, cardInvocation.getDuration());
				try {
					Thread.sleep(duration / 1000_000, (int) (duration % 1000_000));
				} catch (InterruptedException e) {
					Thread.currentThread().interrupt();
					InterruptedIOException interrupted = new InterruptedIOException("Interrupted while playing back the recording");
					interrupted.initCause(e);
					throw interrupted;
				}
			}
			TransceiveInvocation transceiveInvocation = (TransceiveInvocation) cardInvocation;

			byte[] command = transceiveInvocation.getCommand();

			// add rudimentary safeguard
			if (data[0] != command[0] || data[1] != command[1]) {
				throw new IllegalStateException("Expected command start CLA + INS " + ByteArrayHexStringConverter.toHexString(command, 0, 2) + ", got "
						+ ByteArrayHexStringConverter.toHexString(data, 0, 2));
			}

			if (exactCommands && !Arrays.equals(command, data)) {
				throw new IllegalStateException(
						"Expected command " + ByteArrayHexStringConverter.toHexString(command) + ", got " + ByteArrayHexStringConverter.toHexString(data));
			}

			if (transceiveInvocation.response != null) {
				return transceiveInvocation.response;
			}
			Exception exception = transceiveInvocation.exception;
			if (exception != null) {
				// the card did not respond, as when it was recorded. A card throws IOException, so an exception which was something else is thrown as one
				// which says what it was
				if (exception.getClass() == IOException.class) {
					throw new IOException(exception.getMessage());
				}
				throw new RecordedCardException(AbstractCardInvocation.getExceptionType(exception), exception.getMessage());
			}
			throw new IllegalStateException("Expected a response or an exception for command " + ByteArrayHexStringConverter.toHexString(command));
		}
		throw new IllegalStateException("Expected no more commands, got " + ByteArrayHexStringConverter.toHexString(data));
	}

	public List<CardInvocation> getInvocations() {
		return invocations;
	}

	/**
	 * @return true if all the recorded commands have been played back
	 */

	public boolean isComplete() {
		for (int i = offset; i < invocations.size(); i++) {
			if (invocations.get(i) instanceof TransceiveInvocation) {
				return false;
			}
		}
		return true;
	}

}
