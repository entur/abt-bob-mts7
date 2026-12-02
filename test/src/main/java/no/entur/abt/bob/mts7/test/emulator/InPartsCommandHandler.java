package no.entur.abt.bob.mts7.test.emulator;

import java.io.IOException;
import java.util.Arrays;

/**
 * Returns the response of another handler in parts, using response chaining (61xx and GET RESPONSE), as a card may do with any response (MTS7 section
 * 2.1). A response which is not successful is returned as it is.
 */

public abstract class InPartsCommandHandler implements CardCommandHandler {

	private final CardCommandHandler handler;
	private final int partLength;

	// the rest of a response, without the status word
	private byte[] pending;
	private int offset;

	/**
	 * @param handler    what the card does
	 * @param partLength the maximum number of bytes of data in each response
	 */

	protected InPartsCommandHandler(CardCommandHandler handler, int partLength) {
		if (partLength < 1) {
			throw new IllegalArgumentException("Expected parts of at least one byte");
		}
		this.handler = handler;
		this.partLength = partLength;
	}

	@Override
	public byte[] command(byte[] command) throws IOException {
		pending = null;
		return inParts(handler.command(command));
	}

	@Override
	public byte[] getResponse(byte[] command) throws IOException {
		if (pending != null) {
			return next();
		}
		// the handler has more itself
		return inParts(handler.getResponse(command));
	}

	private byte[] inParts(byte[] response) {
		int length = response.length - StatusWords.SUCCESS.length;
		if (length <= partLength || !StatusWords.isSuccess(response)) {
			return response;
		}
		pending = Arrays.copyOf(response, length);
		offset = 0;
		return next();
	}

	private byte[] next() {
		int length = Math.min(partLength, pending.length - offset);
		byte[] part = Arrays.copyOfRange(pending, offset, offset + length);
		offset += length;

		int remaining = pending.length - offset;
		if (remaining == 0) {
			pending = null;
			return StatusWords.success(part);
		}
		return StatusWords.append(part, StatusWords.more(remaining));
	}
}
