package no.entur.abt.bob.mts7.emulator;

import java.io.IOException;
import java.util.Arrays;

/**
 * Returns the response of another handler in parts, using response chaining (61xx and GET RESPONSE), as a card may do with any response (MTS7 section
 * 2.1). If the handler returns its response in parts itself, each of its parts is returned in parts. A response which is neither successful nor says that
 * there is more is returned as it is.
 */

public abstract class InPartsCommandHandler implements CardCommandHandler {

	private final CardCommandHandler handler;
	private final int partLength;
	private final boolean remainingLength;

	// the rest of a response of the handler, without the status word
	private byte[] pending;
	private int offset;
	// the status word of that response: success, or that the handler has more
	private byte[] status;

	/**
	 * @param handler    what the card does
	 * @param partLength the maximum number of bytes of data in each response
	 */

	protected InPartsCommandHandler(CardCommandHandler handler, int partLength) {
		this(handler, partLength, true);
	}

	/**
	 * @param handler         what the card does
	 * @param partLength      the maximum number of bytes of data in each response
	 * @param remainingLength whether the card says how many bytes are left after a part (61xx), or answers 61 00
	 */

	protected InPartsCommandHandler(CardCommandHandler handler, int partLength, boolean remainingLength) {
		if (partLength < 1) {
			throw new IllegalArgumentException("Expected parts of at least one byte");
		}
		this.handler = handler;
		this.partLength = partLength;
		this.remainingLength = remainingLength;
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
		if (length <= partLength || !(StatusWords.isSuccess(response) || StatusWords.isMore(response))) {
			return response;
		}
		pending = Arrays.copyOf(response, length);
		offset = 0;
		status = Arrays.copyOfRange(response, length, response.length);
		return next();
	}

	private byte[] next() {
		int length = Math.min(partLength, pending.length - offset);
		byte[] part = Arrays.copyOfRange(pending, offset, offset + length);
		offset += length;

		int remaining = pending.length - offset;
		if (remaining == 0) {
			// the status word of the handler: if it has more, the next GET RESPONSE is for the handler
			pending = null;
			return StatusWords.append(part, status);
		}
		return StatusWords.append(part, StatusWords.more(remainingLength ? remaining : 0));
	}
}
